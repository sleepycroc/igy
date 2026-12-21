package proxy

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/token"
)

func textBlock(s string) object { return object{"type": "text", "text": s} }

func appendLines(s string, lines []string) string {
	if len(lines) == 0 {
		return s
	}
	if s == "" {
		return strings.Join(lines, "\n")
	}
	return s + "\n" + strings.Join(lines, "\n")
}

func (h *history) messages(ctx context.Context, input []any) ([]any, error) {
	if h.mode == Restore {
		if err := h.indexCalls(ctx, input); err != nil {
			return nil, err
		}
	}
	out := input[:0]
	for _, entry := range input {
		m := obj(entry)
		if m["role"] == "assistant" && h.removeEcho(m) {
			continue
		}
		if err := h.message(ctx, m); err != nil {
			return nil, err
		}
		out = append(out, entry)
	}
	return out, nil
}

// Harnesses replay assistant text verbatim. Remove only lines already
// generated in this request, never a blanket filter on the [igy] prefix.
func (h *history) removeEcho(m object) bool {
	trim := func(s string) string {
		lines := slices.DeleteFunc(strings.Split(s, "\n"), func(line string) bool { return h.injected[line] })
		return strings.Join(lines, "\n")
	}
	if s := str(m["content"]); s != "" {
		m["content"] = trim(s)
		return m["content"] == "" && len(list(m["tool_calls"])) == 0 && m["function_call"] == nil
	}
	parts := list(m["content"])
	if len(parts) == 0 {
		return false
	}
	m["content"] = slices.DeleteFunc(parts, func(v any) bool {
		p := obj(v)
		if str(p["text"]) == "" {
			return false
		}
		p["text"] = trim(str(p["text"]))
		return p["text"] == ""
	})
	return len(list(m["content"])) == 0 && len(list(m["tool_calls"])) == 0
}

func (h *history) message(ctx context.Context, m object) error {
	if m == nil {
		return errWire
	}
	parts := list(m["content"])
	if parts != nil {
		delete(m, "content")
	}
	if err := h.mask(ctx, m); err != nil {
		return err
	}
	switch {
	case isCall(m):
		return nil
	case strings.HasSuffix(str(m["type"]), "_call_output"):
		h.attach(m, "output")
		return nil
	}
	if parts == nil {
		h.attach(m, "content")
		return nil
	}
	for _, part := range parts {
		block := obj(part)
		if block == nil {
			return errWire
		}
		if err := h.mask(ctx, block); err != nil {
			return err
		}
		switch block["type"] {
		case "tool_result":
			h.attach(block, "content")
		case "text", "input_text", "output_text":
			h.attach(block, "text")
		}
	}
	m["content"] = parts
	h.attach(m, "content")
	return nil
}

// A harness may put the notice before the tool block or in a separate
// assistant turn. Index calls before stripping exact echoes, without making
// session claims or moving the first masked/info notice out of history order.
func (h *history) indexCalls(ctx context.Context, input []any) error {
	for _, v := range input {
		m := obj(v)
		var calls []object
		switch h.path {
		case messages:
			for _, part := range list(m["content"]) {
				if b := obj(part); b["type"] == "tool_use" {
					calls = append(calls, b)
				}
			}
		case chat:
			for _, call := range list(m["tool_calls"]) {
				calls = append(calls, obj(call))
			}
		case responses:
			if isCall(m) {
				calls = append(calls, m)
			}
		}
		for _, call := range calls {
			if err := h.record(ctx, call); err != nil {
				return err
			}
		}
	}
	return nil
}

func (h *history) record(ctx context.Context, call object) error {
	id := cmp.Or(str(call["call_id"]), str(call["id"]))
	if id == "" {
		return nil
	}
	_, err := walk(h.arguments(call).value, func(s string) (string, error) {
		m, maskErr := h.engine.Mask(ctx, "", engine.ModelBound, s)
		if maskErr != nil {
			return "", maskErr
		}
		for _, span := range token.Scan(m.Text) {
			if span.Err != nil {
				continue
			}
			line := "[igy] restored: " + token.Format(span.Token) + " was replaced with the real value for this run"
			h.injected[line] = true
			if !slices.Contains(h.calls[id], line) {
				h.calls[id] = append(h.calls[id], line)
			}
		}
		return s, nil
	})
	return err
}

func (h *history) attach(m object, key string) {
	id := cmp.Or(str(m["tool_use_id"]), str(m["tool_call_id"]), str(m["call_id"]))
	lines := h.lines
	for _, line := range h.calls[id] {
		if !strings.Contains(str(m[key]), line) {
			lines = append(lines, line)
		}
	}
	if len(lines) == 0 {
		return
	}
	for _, line := range lines {
		if !strings.HasPrefix(line, "[igy] blocked:") {
			h.injected[line] = true
		}
	}
	if parts := list(m[key]); parts != nil {
		block := textBlock(strings.Join(lines, "\n"))
		if h.path == responses {
			block["type"] = "input_text"
		}
		m[key] = append(parts, block)
	} else {
		m[key] = appendLines(str(m[key]), lines)
	}
	h.lines = nil
}
