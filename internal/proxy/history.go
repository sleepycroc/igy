package proxy

import (
	"cmp"
	"context"
	"encoding/json"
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
	out := make([]any, 0, len(input))
	for _, entry := range input {
		m := obj(entry)
		if m["role"] == "assistant" && h.removeEcho(m) {
			continue
		}
		if err := h.message(ctx, m); err != nil {
			return nil, err
		}
		out = append(out, entry)
		if h.withNotices != nil {
			h.withNotices = append(h.withNotices, entry)
		}
		if h.path == responses && len(h.lines) > 0 && !h.clientCall(m) {
			notice := object{"role": "user"}
			h.attach(notice, "content")
			if h.withNotices == nil {
				h.withNotices = slices.Clone(out)
			}
			h.withNotices = append(h.withNotices, notice)
		}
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

func (h *history) responseRecord(ctx context.Context, m object) error {
	if err := h.mask(ctx, m, strings.HasSuffix(str(m["type"]), "_call_output")); err != nil {
		return err
	}
	switch m["type"] {
	case "function_call_output", "custom_tool_call_output":
		h.attach(m, "output")
	case "shell_call_output", "local_shell_call_output", "apply_patch_call_output", "computer_call_output":
		// Structured records are not content arrays. Leave the output
		// intact and emit a separate message immediately after this item.
		h.lines = append(h.lines, h.calls[responseCallID(m)]...)
	}
	return nil
}

func (h *history) message(ctx context.Context, m object) error {
	if m == nil {
		return errWire
	}
	if h.path == responses && m["role"] == nil && m["type"] != "message" {
		return h.responseRecord(ctx, m)
	}
	parts := list(m["content"])
	if parts != nil {
		delete(m, "content")
	}
	tool := m["role"] == "tool" || m["role"] == "function"
	if err := h.mask(ctx, m, tool); err != nil {
		return err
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
		if err := h.mask(ctx, block, tool || block["type"] == "tool_result"); err != nil {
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
			if h.clientCall(m) {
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

func responseCallID(item object) string {
	switch item["type"] {
	case "local_shell_call", "local_shell_call_output":
		return cmp.Or(str(item["id"]), str(item["call_id"]))
	default:
		return cmp.Or(str(item["call_id"]), str(item["id"]))
	}
}

func (h *history) record(ctx context.Context, call object) error {
	id := responseCallID(call)
	if id == "" {
		return nil
	}
	restored := func(handle string) {
		line := "[igy] restored: " + handle + " was replaced with the real value for this run"
		h.injected[line] = true
		if !slices.Contains(h.calls[id], line) {
			h.calls[id] = append(h.calls[id], line)
		}
	}
	// Numbers are looked up read-only; the engine only sees strings.
	number := func(literal string) {
		if handle := h.numbers.lookup(literal); handle != "" {
			restored(handle)
		}
	}
	text := func(s string) (string, error) {
		m, err := h.engine.MaskOutside(ctx, "", engine.ModelBound, s, numberSpans(s))
		for _, span := range token.Scan(m.Text) {
			if span.Err == nil {
				restored(token.Format(span.Token))
			}
		}
		return s, err
	}
	value := func(s string) (string, error) {
		texts, numbers, err := documentParts(s)
		for _, literal := range numbers {
			number(literal)
		}
		for _, t := range texts {
			if err == nil {
				_, err = text(t)
			}
		}
		return s, err
	}
	args := h.arguments(call).value
	for _, literal := range nativeNumbers(args) {
		number(literal)
	}
	_, err := walk(args, value, text)
	return err
}

func nativeNumbers(v any) []string {
	switch t := v.(type) {
	case json.Number:
		return []string{string(t)}
	case []any:
		var out []string
		for _, item := range t {
			out = append(out, nativeNumbers(item)...)
		}
		return out
	case object:
		var out []string
		for _, item := range t {
			out = append(out, nativeNumbers(item)...)
		}
		return out
	}
	return nil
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
		h.appends = append(h.appends, func() { m[key] = append(parts, block) })
	} else {
		h.appendNotices(m, key, lines)
	}
	h.lines = nil
}

func (h *history) flushNotices() {
	for _, add := range h.appends {
		add()
	}
}

// appendNotices adds igy's notice lines to a model-bound string once the
// number pass is done, so that pass only ever sees strings as pass 1 left
// them and never takes caller text for igy's notices.
func (h *history) appendNotices(m object, key string, lines []string) {
	h.appends = append(h.appends, func() { m[key] = appendLines(str(m[key]), lines) })
}
