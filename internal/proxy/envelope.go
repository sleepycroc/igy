package proxy

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"maps"
	"strings"
)

// These fields require a JSON object. Other strings can also carry JSON,
// but a malformed document there is ordinary text, not a protocol error.
type envelope struct {
	owner object
	key   string
}

// History is processed separately. Exempt only scalar controls at the
// request root; schema members and tool data can have the same names.
func (h *history) maskContext(ctx context.Context, body object) error {
	controls := make(object)
	for _, key := range []string{
		"max_tokens", "max_output_tokens", "max_completion_tokens", "temperature",
		"top_p", "top_k", "n", "seed", "frequency_penalty", "presence_penalty",
	} {
		if number, ok := body[key].(json.Number); ok {
			controls[key] = number
			delete(body, key)
		}
	}
	_, err := walk(body, h.saved, func(s string) (string, error) { return h.text(ctx, s) })
	maps.Copy(body, controls)
	return err
}

func (h *history) envelopes(m object) []envelope {
	var fields []envelope
	switch h.path {
	case chat:
		if fn := obj(m["function_call"]); fn != nil {
			fields = append(fields, envelope{fn, "arguments"})
		}
		for _, v := range list(m["tool_calls"]) {
			if fn := obj(obj(v)["function"]); fn != nil {
				fields = append(fields, envelope{fn, "arguments"})
			}
		}
	case responses:
		switch m["type"] {
		case "function_call", "mcp_call", "mcp_approval_request":
			fields = append(fields, envelope{m, "arguments"})
		case "local_shell_call_output":
			fields = append(fields, envelope{m, "output"})
		}
	}
	return fields
}

func (h *history) mask(ctx context.Context, m object) error {
	fields := h.envelopes(m)
	for _, f := range fields {
		if f.key == "arguments" && !jsontext.Value(str(f.owner[f.key])).IsValid() {
			return errWire
		}
	}
	if _, err := walk(m, h.saved, func(s string) (string, error) { return h.text(ctx, s) }); err != nil {
		return err
	}
	for _, f := range fields {
		value, err := decode(strings.NewReader(str(f.owner[f.key])))
		if err != nil || obj(value) == nil {
			return errWire
		}
	}
	return nil
}
