package proxy

import (
	"cmp"
	"context"
	"encoding/json"
	"slices"
	"strings"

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
	for _, call := range list(m["tool_calls"]) {
		h.record(obj(call))
	}
	switch m["type"] {
	case "function_call", "custom_tool_call":
		h.record(m)
		return nil
	case "function_call_output", "custom_tool_call_output":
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
		case "tool_use":
			h.record(block)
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

// Reconstruct the association from the supplied history, not a global cache
// keyed by provider call IDs (which may repeat across sessions).
func (h *history) record(call object) {
	if h.mode != Restore {
		return
	}
	id := cmp.Or(str(call["call_id"]), str(call["id"]))
	if id == "" {
		return
	}
	input := call["input"]
	if input == nil {
		input = cmp.Or(str(call["arguments"]), str(obj(call["function"])["arguments"]))
	}
	data, err := json.Marshal(input)
	if err != nil {
		return
	}
	for _, span := range token.Scan(string(data)) {
		if span.Err == nil {
			line := "[igy] restored: " + token.Format(span.Token) + " was replaced with the real value for this run"
			h.calls[id] = append(h.calls[id], line)
		}
	}
}

func (h *history) attach(m object, key string) {
	id := cmp.Or(str(m["tool_use_id"]), str(m["tool_call_id"]), str(m["call_id"]))
	lines := append(h.lines, h.calls[id]...)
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
