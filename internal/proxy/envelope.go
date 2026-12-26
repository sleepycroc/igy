package proxy

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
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
	w := fieldWalker{
		value: func(s string, field detect.TextField) (string, error) {
			return h.textMask(ctx, result).field(h.numbers, s, field)
		},
		name: func(s string) (string, error) { return h.name(ctx, s, result) },
	}
	if _, err := w.walk(m, detect.Protocol); err != nil {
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

func (mask textMask) field(n *numberIndex, text string, field detect.TextField) (string, error) {
	mask.kind = field
	switch field {
	case detect.FreeText, detect.Command, detect.Arguments:
		// Keep explicit first-use discovery in serialized commands.
		// ReplayContext restricts subsequent copies to command values.
	case detect.Protocol, detect.Schema:
		mask.replay = nil
		mask.observe = nil
	}
	return mask.documentStrings(n, text)
}

// Scan each representation: a registration may match the serialized text
// itself, or become visible only after unescaping. Walk the original object
// so rewriting a member name cannot silently collapse it onto another key.
type textMask struct {
	observe func(string)
	scan    func(string) (string, error)
	// replay sees only a complete user field, never its decoded children.
	replay func(engine.Field) (string, error)
	// detects reports, without side effects, whether masking would change
	// any of the texts.
	detects func([]string) (bool, error)
	// saved reports whether a number literal is saved (read-only).
	saved  func(string) bool
	kind   detect.TextField
	result bool
}

func (mask textMask) text(text string) (string, error) {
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
	child := func(child string) (string, error) {
		next, maskErr := mask.text(child)
		changed = changed || next != child
		return next, maskErr
	}
	safe, err := walk(value, child, child)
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
		if parseErr != nil || mask.lostInStrings(value, safe, scanned) {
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

// Only tool results can mix records with same-line prose. Elsewhere keep
// whole documents and JSON Lines, including standalone quoted strings.
func (mask textMask) records(text, raw string) (string, error) {
	var parts []string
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
		scanned, err := mask.scanRecord(text, raw, record)
		if err != nil {
			return "", err
		}
		safe, err := mask.document(record, scanned, value)
		if err != nil {
			return "", err
		}
		if safe != scanned {
			parts = append(parts, text[copied:start], safe)
			copied = end
		}
	}
	if copied == 0 {
		return raw, nil
	}
	// Retain raw matching across record boundaries as well as inside logs.
	joined := strings.Join(append(parts, text[copied:]), "")
	if raw == text {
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
