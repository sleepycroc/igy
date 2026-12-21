package proxy

import (
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"strings"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/exitcheck"
)

// Handles contain no characters requiring JSON escaping. Lift only the
// changed ranges through each enclosing string; never re-encode its context.
type textMask struct {
	scan     func(engine.ModelText) ([]engine.Edit, error)
	numbers  *matcher
	budget   int
	boundary engine.StringBoundary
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

// Only a parsed document introduces structural boundaries. In prose,
// quotes are data: passwords and assignment detectors can span them.
func (mask *textMask) layer(text string) ([]engine.Edit, error) {
	mask.budget -= len(text)
	if mask.budget < 0 {
		return nil, errWire
	}
	trimmed := strings.TrimSpace(text)
	if strings.HasPrefix(trimmed, `"`) && json.Valid([]byte(trimmed)) {
		return mask.fragment(trimmed[1:len(trimmed)-1], strings.IndexByte(text, '"')+1, true)
	}
	var edits []engine.Edit
	pos := 0
	for cursor := 0; cursor < len(text); {
		next := strings.IndexAny(text[cursor:], "[{")
		if next < 0 {
			break
		}
		start := cursor + next
		d := json.NewDecoder(strings.NewReader(text[start:]))
		var record json.RawMessage
		if err := d.Decode(&record); err != nil {
			var syntax *json.SyntaxError
			cost := len(text) - start
			if errors.As(err, &syntax) {
				cost = int(syntax.Offset)
			}
			mask.budget -= cost
			if mask.budget < 0 {
				return nil, errWire
			}
			cursor = start + 1
			continue
		}
		prefix, err := mask.fragment(text[pos:start], pos, false)
		if err != nil {
			return nil, err
		}
		end := start + int(d.InputOffset())
		inner, err := mask.record(text[start:end])
		if err != nil {
			return nil, err
		}
		edits = append(edits, prefix...)
		for _, edit := range inner {
			edit.Start += start
			edit.End += start
			edits = append(edits, edit)
		}
		pos, cursor = end, end
	}
	tail, err := mask.fragment(text[pos:], pos, false)
	if err != nil {
		return nil, err
	}
	return append(edits, tail...), nil
}

func (mask *textMask) fragment(text string, base int, quoted bool) ([]engine.Edit, error) {
	if text == "" {
		return nil, nil
	}
	var literal map[int]bool
	if quoted {
		outer := mask.boundary
		mask.boundary = engine.StringBoundary{Quoted: true, Padding: strings.TrimSpace(text) != text}
		defer func() { mask.boundary = outer }()
	} else {
		literal = mask.numbers.literalSlashes(text)
	}
	decoded, raw := exitcheck.DecodeJSONLayer(text, literal)
	if !quoted && raw != nil {
		decoded = mask.numbers.pathText(decoded, raw)
	}
	var edits []engine.Edit
	var err error
	if quoted || raw != nil {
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
		hits, err := mask.scan(engine.ModelText{Text: text[pos:end], StringBoundary: mask.boundary})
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
	// Only malformed or nonstandard records (e.g. Unicode spaces) reach
	// this fallback. A colon and comma alone are ordinary prose.
	open := strings.IndexAny(text, "[{")
	for _, slot := range detect.NumberSlots(text, false) {
		if open < 0 || open >= slot[0] {
			continue
		}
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

// Traverse tokens rather than a map: duplicate names in logs must not
// hide earlier values. Only string interiors can receive text edits.
func (mask *textMask) record(text string) ([]engine.Edit, error) {
	d := json.NewDecoder(strings.NewReader(text))
	d.UseNumber()
	var edits []engine.Edit
	for pos := 0; pos < len(text); {
		value, err := d.Token()
		if err != nil {
			return nil, errWire
		}
		end := int(d.InputOffset())
		switch v := value.(type) {
		case string:
			start := pos + strings.IndexByte(text[pos:end], '"') + 1
			inner, scanErr := mask.fragment(text[start:end-1], start, true)
			if scanErr != nil {
				return nil, scanErr
			}
			edits = append(edits, inner...)
		case json.Number:
			if mask.numbers.matches(string(v)) {
				return nil, errWire
			}
		case bool, nil:
			// Match the original refusal policy for saved literal words.
			if mask.numbers.exact(strings.TrimLeft(text[pos:end], " \t\r\n,:")) != "" {
				return nil, errWire
			}
		}
		pos = end
	}
	// A rewritten key must not collide with another member.
	if len(edits) != 0 && jsontext.Value(text).IsValid() && !jsontext.Value(splice(text, edits)).IsValid() {
		return nil, errWire
	}
	return edits, nil
}
