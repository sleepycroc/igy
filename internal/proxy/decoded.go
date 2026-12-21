package proxy

import (
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"regexp"
	"strings"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/exitcheck"
)

// Handles contain no characters requiring JSON escaping. Lift only the
// changed ranges through each enclosing string; never re-encode its context.
type textMask struct {
	scan    func(string) ([]engine.Edit, error)
	numbers *matcher
	budget  int
}

func (mask textMask) text(text string) (string, error) {
	mask.budget = 64*len(text) + 1<<16
	edits, err := mask.layer(text)
	if err != nil {
		return "", err
	}
	return splice(text, edits), nil
}

func splice(text string, edits []engine.Edit) string {
	if len(edits) == 0 {
		return text
	}
	parts := make([]string, 0, 2*len(edits)+1)
	pos := 0
	for _, edit := range edits {
		parts = append(parts, text[pos:edit.Start], edit.Handle)
		pos = edit.End
	}
	return strings.Join(append(parts, text[pos:]), "")
}

// Consume escaped delimiters as units. A quoted fragment can occur
// anywhere, including after a log tag or in a truncated outer document.
var quotedFragment = regexp.MustCompile(`(?s)\\.|"(?:[^"\\]|\\.)*"`)

func (mask *textMask) layer(text string) ([]engine.Edit, error) {
	mask.budget -= len(text)
	if mask.budget < 0 {
		return nil, errWire
	}
	var edits []engine.Edit
	pos := 0
	for _, bounds := range quotedFragment.FindAllStringIndex(text, -1) {
		start, end := bounds[0], bounds[1]
		if text[start] != '"' {
			continue
		}
		prefix, err := mask.fragment(text[pos:start], pos, false)
		if err != nil {
			return nil, err
		}
		inner, err := mask.fragment(text[start+1:end-1], start+1, true)
		if err != nil {
			return nil, err
		}
		edits = append(append(edits, prefix...), inner...)
		pos = end
	}
	tail, err := mask.fragment(text[pos:], pos, false)
	if err != nil {
		return nil, err
	}
	edits = append(edits, tail...)
	if len(edits) > 0 && strings.Contains(text, "{") {
		if err = mask.validate(text, edits); err != nil {
			return nil, err
		}
	}
	return edits, nil
}

func (mask *textMask) fragment(text string, base int, quoted bool) ([]engine.Edit, error) {
	if text == "" {
		return nil, nil
	}
	decoded, raw := exitcheck.DecodeJSONLayer(text)
	if !quoted && raw != nil {
		decoded = mask.numbers.pathText(decoded, raw)
	}
	var edits []engine.Edit
	var err error
	if raw != nil && mask.numbers.exact(decoded) == "" && (quoted || strings.Contains(decoded, `\u`)) {
		edits, err = mask.layer(decoded)
	} else {
		edits, err = mask.content(decoded)
	}
	if err != nil {
		return nil, err
	}
	for i, edit := range edits {
		if raw != nil {
			edit.Start, edit.End = raw(edit.Start), raw(edit.End)
		}
		edit.Start += base
		edit.End += base
		edits[i] = edit
	}
	return edits, nil
}

// An unquoted handle would invalidate a serialized document. Refuse a
// saved numeric slot before forwarding; never discover from any such slot.
func (mask *textMask) content(text string) ([]engine.Edit, error) {
	trimmed := strings.TrimSpace(text)
	if detect.JSONNumber(trimmed) && strings.ContainsAny(trimmed, ".Ee-") && !mask.numbers.matches(trimmed) {
		return nil, nil
	}
	var edits []engine.Edit
	pos := 0
	add := func(end int) error {
		if end == pos {
			return nil
		}
		hits, err := mask.scan(text[pos:end])
		if err != nil {
			return err
		}
		for _, hit := range hits {
			hit.Start += pos
			hit.End += pos
			edits = append(edits, hit)
		}
		return nil
	}
	for _, slot := range detect.NumberSlots(text, false) {
		if mask.numbers.matches(text[slot[0]:slot[1]]) {
			return nil, errWire
		}
		if err := add(slot[0]); err != nil {
			return nil, err
		}
		pos = slot[1]
	}
	if err := add(len(text)); err != nil {
		return nil, err
	}
	return edits, nil
}

// A rewrite must not introduce duplicate member names. Validate complete
// embedded objects without discarding duplicate or truncated log records.
func (mask *textMask) validate(text string, edits []engine.Edit) error {
	for pos := 0; pos < len(text); {
		next := strings.IndexByte(text[pos:], '{')
		if next < 0 {
			break
		}
		start := pos + next
		d := json.NewDecoder(strings.NewReader(text[start:]))
		var record json.RawMessage
		if err := d.Decode(&record); err != nil {
			// Charge only the bytes examined, not the rest of a long log
			// every time a non-JSON brace appears in prose.
			var syntax *json.SyntaxError
			cost := len(text) - start
			if errors.As(err, &syntax) {
				cost = int(syntax.Offset)
			}
			mask.budget -= cost
			if mask.budget < 0 {
				return errWire
			}
			pos = start + 1
			continue
		}
		pos = start + int(d.InputOffset())
		var local []engine.Edit
		for len(edits) != 0 && edits[0].Start < pos {
			edit := edits[0]
			edits = edits[1:]
			if edit.Start >= start && edit.End <= pos {
				edit.Start -= start
				edit.End -= start
				local = append(local, edit)
			}
		}
		if len(local) != 0 && record.IsValid() &&
			!jsontext.Value(splice(text[start:pos], local)).IsValid() {
			return errWire
		}
	}
	return nil
}
