package proxy

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"maps"
	"reflect"
	"strings"
	"unicode"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/token"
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
	_, err := walk(body, h.saved, func(s string) (string, error) { return h.text(ctx, s, false) })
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

func (h *history) mask(ctx context.Context, m object, result bool) error {
	fields := h.envelopes(m)
	for _, f := range fields {
		if f.key == "arguments" && !jsontext.Value(str(f.owner[f.key])).IsValid() {
			return errWire
		}
	}
	if _, err := walk(m, h.saved, func(s string) (string, error) { return h.text(ctx, s, result) }); err != nil {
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
type textMask struct {
	scan   func(string) (string, error)
	plain  func(string) (string, error)
	result bool
}

func (mask textMask) text(text string) (string, error) {
	if !strings.ContainsAny(text, `[{"\`) && !detect.JSONNumber(strings.TrimSpace(text)) {
		return mask.plain(text)
	}
	raw, err := mask.scan(text)
	if err != nil {
		return "", err
	}
	if !strings.ContainsAny(text, `[{"`) {
		return raw, nil
	}
	return mask.records(text, raw)
}

func (mask textMask) document(text, raw string, value any) (string, error) {
	changed := false
	// The raw scan already covers numeric literals in serialized text.
	// An unquoted handle makes the document unsafe and is refused below.
	safe, err := walk(value, nil, func(child string) (string, error) {
		next, maskErr := mask.text(child)
		changed = changed || next != child
		return next, maskErr
	})
	if err != nil {
		return "", err
	}
	if raw == text && !changed {
		return raw, nil
	}
	// Preserve whitespace and key order when the raw scan already gave the
	// same result. An opaque registration may cover the entire document.
	if raw != text {
		if _, tokenErr := token.Parse(raw); tokenErr == nil || raw == engine.DeletedMarker {
			return raw, nil
		}
		scanned, parseErr := decode(strings.NewReader(raw))
		if parseErr != nil {
			return "", errWire
		}
		if reflect.DeepEqual(scanned, safe) {
			return raw, nil
		}
	}
	encoded, err := json.Marshal(safe)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}

// Only decoded prose outside a document is eligible for discovery.
// Leave partial records and escaped fragments to the saved-only pass.
func (mask textMask) prose(s string) (string, error) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" || strings.ContainsAny(s, `[{\`) || detect.JSONNumber(trimmed) {
		return s, nil
	}
	return mask.plain(s)
}

// Only tool results can mix records with same-line prose. Elsewhere keep
// whole documents and JSON Lines, including standalone quoted strings.
func (mask textMask) records(text, raw string) (string, error) {
	var parts []string
	changed := false
	copied := 0
	budget := 4 * len(text)
	for pos := 0; pos < len(text); {
		start := recordStart(text, pos, mask.result)
		if start == len(text) {
			break
		}
		pos = start + 1
		value, size := decodeRecord(text[start:], mask.result && text[start] != '"')
		if value == nil {
			// Malformed outer brackets may contain valid inner records.
			// Bound overlapping failed parses, never forward unscanned text.
			budget -= size
			if budget < 0 {
				return "", errWire
			}
			continue
		}
		end := start + size
		pos = end
		record := text[start:end]
		scanned := record
		if raw != text {
			var err error
			scanned, err = mask.scan(record)
			if err != nil {
				return "", err
			}
		}
		safe, err := mask.document(record, scanned, value)
		if err != nil {
			return "", err
		}
		prefix, err := mask.prose(text[copied:start])
		if err != nil {
			return "", err
		}
		changed = changed || safe != scanned || prefix != text[copied:start]
		parts = append(parts, prefix, safe)
		copied = end
	}
	tail, err := mask.prose(text[copied:])
	if err != nil {
		return "", err
	}
	if !changed && tail == text[copied:] {
		return raw, nil
	}
	return mask.reconcile(raw, strings.Join(append(parts, tail), ""), raw != text)
}

// Retain raw matches across record boundaries as well as inside logs.
func (mask textMask) reconcile(raw, joined string, rawChanged bool) (string, error) {
	if !rawChanged {
		return joined, nil
	}
	if _, err := token.Parse(raw); err == nil || raw == engine.DeletedMarker {
		return raw, nil
	}
	return mask.scan(joined)
}

func recordStart(text string, pos int, result bool) int {
	line := pos == 0 || text[pos-1] == '\n' || text[pos-1] == '\r'
	for offset, r := range text[pos:] {
		switch r {
		case '\n', '\r':
			line = true
			continue
		case '{', '[':
			if line || result {
				return pos + offset
			}
		case '"':
			if line {
				return pos + offset
			}
		}
		line = line && unicode.IsSpace(r)
	}
	return len(text)
}

// The size is the consumed record length or the failed scan's byte cost.
func decodeRecord(text string, inline bool) (any, int) {
	d := json.NewDecoder(strings.NewReader(text))
	d.UseNumber()
	var value any
	if err := d.Decode(&value); err != nil {
		var syntax *json.SyntaxError
		if errors.As(err, &syntax) {
			return nil, int(syntax.Offset)
		}
		return nil, len(text)
	}
	end := int(d.InputOffset())
	if !inline {
		rest := strings.TrimLeftFunc(text[end:], func(r rune) bool {
			return r != '\n' && r != '\r' && unicode.IsSpace(r)
		})
		if rest != "" && rest[0] != '\n' && rest[0] != '\r' {
			return nil, end
		}
	}
	return value, end
}
