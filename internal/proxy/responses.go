package proxy

import (
	"context"
	"fmt"
	"maps"
	"strconv"
)

func (s *stream) responsesEvent(ctx context.Context, m object) error {
	if m["output_index"] != nil {
		if err := s.insertNotices(0); err != nil {
			return err
		}
	}
	switch m["type"] {
	case "response.completed", "response.incomplete", "response.failed":
		return s.finishResponse(ctx, m)
	}
	if s.mode == MaskOnly {
		return s.send(m)
	}
	return s.orderOutput(ctx, m)
}

func (s *stream) responseFrame(ctx context.Context, m object) error {
	idx := m["output_index"]
	key := fmt.Sprint(idx)
	item := obj(m["item"])
	switch m["type"] {
	case "response.output_item.added":
		if s.clientCall(item) {
			s.blocks[key] = item
			return nil
		}
	case "response.function_call_arguments.delta", "response.function_call_arguments.done",
		"response.custom_tool_call_input.delta", "response.custom_tool_call_input.done",
		"response.apply_patch_call_operation_diff.delta", "response.apply_patch_call_operation_diff.done":
		return collectArguments(s.blocks[key], m)
	case "response.output_text.delta":
		m["delta"] = s.delta(ctx, key, str(m["delta"]))
	case "response.output_text.done":
		return s.finishText(ctx, key, m)
	case "response.content_part.done":
		if p := obj(m["part"]); p["type"] == "output_text" {
			p["text"] = s.display(ctx, str(p["text"]))
		}
	case "response.output_item.done":
		if s.clientCall(item) {
			return s.completeItem(ctx, idx, item)
		}
		m["item"] = s.output(ctx, item, true)
	default:
		// Native tools may also report progress. Never leak a call's id or
		// inputs while its verdict is pending.
		if s.blocks[key] != nil {
			return nil
		}
	}
	return s.send(m)
}

func (s *stream) finishResponse(ctx context.Context, m object) error {
	if err := s.insertNotices(0); err != nil {
		return err
	}
	if err := s.snapshot(ctx, obj(m["response"]), m["type"] == "response.completed"); err != nil {
		return err
	}
	return s.send(m)
}

func (s *stream) finishText(ctx context.Context, key string, m object) error {
	if tail := s.tail(ctx, key); tail != "" {
		s.resequence = true
		extra := maps.Clone(m)
		delete(extra, "text")
		extra["type"] = "response.output_text.delta"
		extra["delta"] = tail
		if err := s.send(extra); err != nil {
			return err
		}
	}
	m["text"] = s.display(ctx, str(m["text"]))
	return s.send(m)
}

func collectArguments(call, m object) error {
	if call == nil {
		return errWire
	}
	field := "arguments"
	if call["type"] == "custom_tool_call" {
		field = "input"
	}
	if call["type"] == "apply_patch_call" {
		call = obj(call["operation"])
		if call == nil {
			return errWire
		}
		field = "diff"
	}
	if v, ok := m[field].(string); ok {
		call[field] = v
	} else {
		call[field] = str(call[field]) + str(m["delta"])
	}
	return nil
}

func (s *stream) completeItem(ctx context.Context, idx any, item object) error {
	key := fmt.Sprint(idx)
	call := s.blocks[key]
	if call == nil {
		call = object{}
	}
	delete(s.blocks, key)
	maps.Copy(call, item)
	checked := s.output(ctx, call, true)
	s.done[key] = checked
	if err := s.insertNotices(idx); err != nil {
		return err
	}
	return s.emitItem(idx, checked)
}

// A completed response repeats the entire output. Reuse the same verdict,
// including its replacement item, instead of forwarding unchecked snapshots.
func (s *stream) snapshot(ctx context.Context, r object, success bool) error {
	if r == nil {
		return errWire
	}
	out := list(r["output"])
	for i, v := range out {
		// A lower call may have completed only in this snapshot. Its
		// verdict must be emitted before releasing the next queued item.
		if err := s.flushOutput(ctx, i); err != nil {
			return err
		}
		key := strconv.Itoa(i)
		if s.mode == Restore && s.clientCall(obj(v)) && s.done[key] == nil {
			delete(s.blocks, key)
			s.done[key] = s.output(ctx, obj(v), success && completed(r))
			if err := s.insertNotices(i); err != nil {
				return err
			}
			if err := s.emitItem(i, s.done[key]); err != nil {
				return err
			}
		}
		if checked := s.done[key]; checked != nil {
			out[i] = checked
		} else {
			out[i] = s.output(ctx, obj(v), false)
		}
	}
	if len(s.blocks) > 0 || len(s.waiting) > 0 {
		s.notice("[igy] blocked: missing complete tool call. Retry the entire call.")
		clear(s.blocks)
		clear(s.waiting)
	}
	if err := s.insertNotices(len(out)); err != nil {
		return err
	}
	if len(s.inserted) > 0 {
		r["output"] = s.withNotices(out)
	}
	return nil
}

func (s *stream) emitItem(idx any, item object) error {
	s.resequence = true
	start := maps.Clone(item)
	start["status"] = "in_progress"
	field := "arguments"
	kind := "function_call_arguments"
	switch item["type"] {
	case "message":
		start["content"] = []any{}
	case "custom_tool_call":
		field = "input"
		kind = "custom_tool_call_input"
		start[field] = ""
	case "function_call":
		start[field] = ""
	}
	if err := s.send(object{"type": "response.output_item.added", "output_index": idx, "item": start}); err != nil {
		return err
	}
	switch item["type"] {
	case "function_call", "custom_tool_call":
		event := object{
			"type": "response." + kind + ".delta", "item_id": item["id"],
			"output_index": idx, "delta": item[field],
		}
		// The wire encoder renumbers indexes. Build both frames from the
		// provider index before either frame is sent.
		done := maps.Clone(event)
		delete(done, "delta")
		done["type"] = "response." + kind + ".done"
		done[field] = item[field]
		if err := s.send(event); err != nil {
			return err
		}
		if err := s.send(done); err != nil {
			return err
		}
	case "message":
		if err := s.emitMessage(idx, item); err != nil {
			return err
		}
	}
	return s.send(object{"type": "response.output_item.done", "output_index": idx, "item": item})
}

func (s *stream) emitMessage(idx any, item object) error {
	for i, v := range list(item["content"]) {
		base := object{"item_id": item["id"], "output_index": idx, "content_index": i}
		empty := object{"type": "output_text", "text": "", "annotations": []any{}}
		for _, event := range []object{
			{"type": "response.content_part.added", "part": empty},
			{"type": "response.output_text.delta", "delta": obj(v)["text"], "logprobs": []any{}},
			{"type": "response.output_text.done", "text": obj(v)["text"], "logprobs": []any{}},
			{"type": "response.content_part.done", "part": v},
		} {
			maps.Copy(event, base)
			if err := s.send(event); err != nil {
				return err
			}
		}
	}
	return nil
}
