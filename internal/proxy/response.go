package proxy

import (
	"context"
	"strings"
)

func (x *exchange) response(ctx context.Context, body object) {
	switch x.path {
	case messages:
		blocks := list(body["content"])
		allowed := false
		for i, b := range blocks {
			m := obj(b)
			switch m["type"] {
			case "text":
				m["text"] = x.display(ctx, str(m["text"]))
			case "tool_use":
				line, ok := x.check(ctx, m)
				switch {
				case !ok:
					blocks[i] = textBlock(line)
				default:
					allowed = true
					x.notice(line)
				}
			}
		}
		if !allowed && body["stop_reason"] == "tool_use" {
			body["stop_reason"] = "end_turn"
		}
		if len(x.visible) > 0 {
			body["content"] = append(blocks, textBlock(strings.Join(x.visible, "\n")))
		}
	case chat:
		for _, item := range list(body["choices"]) {
			choice := obj(item)
			msg := obj(choice["message"])
			if msg != nil {
				x.chatMessage(ctx, choice, msg)
			}
		}
	case responses:
		out := list(body["output"])
		for i, item := range out {
			out[i] = x.output(ctx, obj(item), completed(body))
		}
		if len(x.visible) > 0 {
			body["output"] = append(out, assistant("msg_igy_notice", strings.Join(x.visible, "\n")))
		}
	}
}

func (x *exchange) notice(line string) {
	if line != "" {
		x.visible = append(x.visible, line)
	}
}

func (x *exchange) chatMessage(ctx context.Context, choice, msg object) {
	if s, ok := msg["content"].(string); ok {
		msg["content"] = x.display(ctx, s)
	}
	// JSON and the assembled last SSE delta share this boundary. A parseable
	// prefix does not make a filtered or truncated generation executable.
	if x.mode == Restore && !normalFinish(choice) && (msg["tool_calls"] != nil || msg["function_call"] != nil) {
		delete(msg, "tool_calls")
		delete(msg, "function_call")
		x.notice("[igy] blocked: unfinished tool call. Retry the complete call.")
	}
	calls := list(msg["tool_calls"])
	kept := make([]any, 0, len(calls))
	lines := x.visible
	x.visible = nil
	for _, item := range calls {
		line, ok := x.check(ctx, obj(item))
		if ok {
			kept = append(kept, item)
		}
		if line != "" {
			lines = append(lines, line)
		}
	}
	if len(kept) > 0 {
		msg["tool_calls"] = kept
	} else {
		delete(msg, "tool_calls")
		if choice["finish_reason"] == "tool_calls" {
			choice["finish_reason"] = "stop"
		}
	}
	if call := obj(msg["function_call"]); call != nil {
		line, ok := x.check(ctx, call)
		if !ok {
			delete(msg, "function_call")
			choice["finish_reason"] = "stop"
		}
		if line != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) > 0 {
		msg["content"] = appendLines(str(msg["content"]), lines)
	}
}

func normalFinish(choice object) bool {
	switch choice["finish_reason"] {
	case nil, "stop", "tool_calls", "function_call":
		return true
	default:
		return false
	}
}

func assistant(id, text string) object {
	part := object{"type": "output_text", "text": text, "annotations": []any{}}
	return object{"type": "message", "id": id, "role": "assistant", "status": "completed", "content": []any{part}}
}

func completed(r object) bool {
	return r["status"] == nil || r["status"] == "completed"
}

func (x *exchange) output(ctx context.Context, item object, confirmed bool) object {
	switch {
	case x.mode == Restore && x.clientCall(item):
		if !completed(item) || (!confirmed && item["status"] != "completed") {
			return assistant("msg_igy_"+str(item["id"]), "[igy] blocked: incomplete tool call. Retry the entire call.")
		}
		line, ok := x.check(ctx, item)
		if !ok {
			return assistant("msg_igy_"+str(item["id"]), line)
		}
		x.notice(line)
	case item["type"] == "message":
		for _, v := range list(item["content"]) {
			if part := obj(v); part["type"] == "output_text" {
				part["text"] = x.display(ctx, str(part["text"]))
			}
		}
	}
	return item
}
