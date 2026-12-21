package proxy

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/token"
)

// These fields require a JSON object. Other strings can also carry JSON,
// but a malformed document there is ordinary text, not a protocol error.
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
	if _, err := walk(m, func(s string) (string, error) { return h.text(ctx, s) }); err != nil {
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

// Scan each representation: a registration may match the serialized text
// itself, or become visible only after unescaping. Walk the original object
// so rewriting a member name cannot silently collapse it onto another key.
func maskText(text string, mask func(string) (string, error)) (string, error) {
	raw, err := mask(text)
	if err != nil {
		return "", err
	}
	trimmed := strings.TrimSpace(text)
	if trimmed == "" || !strings.ContainsAny(trimmed[:1], `[{"`) || !json.Valid([]byte(trimmed)) {
		if strings.ContainsAny(text, "\r\n") && strings.ContainsAny(text, `[{"`) {
			return maskRecords(text, raw, mask)
		}
		return raw, nil
	}
	value, parseErr := decode(strings.NewReader(trimmed))
	if parseErr != nil {
		return "", parseErr
	}
	safe, err := walk(value, func(child string) (string, error) { return maskText(child, mask) })
	if err != nil {
		return "", err
	}
	// Preserve whitespace and key order when the raw scan already gave the
	// same result. An opaque registration may cover the entire document.
	scanned, parseErr := decode(strings.NewReader(raw))
	if parseErr != nil {
		if _, tokenErr := token.Parse(raw); tokenErr == nil || raw == engine.DeletedMarker {
			return raw, nil
		}
		return "", errWire
	}
	if reflect.DeepEqual(scanned, safe) {
		return raw, nil
	}
	encoded, err := json.Marshal(safe)
	if err != nil {
		return "", err
	}
	start := strings.Index(text, trimmed)
	return mask(text[:start] + string(encoded) + text[start+len(trimmed):])
}

// Tool output may mix logs, JSON Lines and pretty-printed records. Decode
// from a line boundary, not one line at a time: a record may span lines.
// Preserve surrounding whitespace, delimiters and non-JSON output verbatim.
func maskRecords(text, raw string, mask func(string) (string, error)) (string, error) {
	var parts []string
	copied := 0
	for pos := 0; pos < len(text); {
		start := len(text) - len(strings.TrimLeft(text[pos:], " \t\r\n"))
		if start == len(text) {
			break
		}
		end := recordEnd(text, start)
		if end > start {
			record := text[start:end]
			safe, err := maskText(record, mask)
			if err != nil {
				return "", err
			}
			if safe != record {
				parts = append(parts, text[copied:start], safe)
				copied = end
			}
		}
		next := strings.IndexAny(text[end:], "\r\n")
		if next < 0 {
			break
		}
		pos = end + next + 1
	}
	if copied == 0 {
		return raw, nil
	}
	// Retain raw matching across record boundaries as well as inside logs.
	joined := strings.Join(append(parts, text[copied:]), "")
	if raw == text {
		return joined, nil
	}
	return mask(joined)
}

func recordEnd(text string, start int) int {
	if text[start] != '{' && text[start] != '[' && text[start] != '"' {
		return start
	}
	decoder := json.NewDecoder(strings.NewReader(text[start:]))
	var record json.RawMessage
	if decoder.Decode(&record) != nil {
		return start
	}
	end := start + int(decoder.InputOffset())
	rest := strings.TrimLeft(text[end:], " \t")
	if rest != "" && rest[0] != '\n' && rest[0] != '\r' {
		return start
	}
	return end
}
