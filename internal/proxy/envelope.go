package proxy

import (
	"context"
	"encoding/json"
	"strings"
)

// These fields contain a second JSON document on the wire. Never infer
// encoding from a member name alone: custom input and ordinary text are opaque.
type envelope struct {
	owner object
	key   string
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
		value, err := decode(strings.NewReader(str(f.owner[f.key])))
		if err != nil || obj(value) == nil {
			return errWire
		}
		f.owner[f.key] = value
	}
	if _, err := walk(m, func(s string) (string, error) { return h.text(ctx, s) }); err != nil {
		return err
	}
	for _, f := range fields {
		value, exists := f.owner[f.key]
		if !exists {
			return errWire
		}
		data, err := json.Marshal(value)
		if err != nil {
			return err
		}
		f.owner[f.key] = string(data)
	}
	return nil
}
