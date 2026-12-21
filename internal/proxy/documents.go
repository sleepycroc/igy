package proxy

import (
	"encoding/json/jsontext"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/token"
)

// numericDoc is a string whose content is a JSON object or array holding
// number tokens, directly or in string members that are such documents.
// Each number is swapped for an inert placeholder string, so the text path
// sees every other byte exactly as sent but never a number: nothing can be
// detected or registered from one.
type numericDoc struct {
	source  string
	text    string
	numbers []string
	spans   []edit
	base    rune
}

// An edit replaces source bytes [start,end) with text.
type edit struct {
	text       string
	start, end int
}

// Shadowed members still carry data: a document with repeated names is
// walked like any other, never left to raw text scanning.
var duplicates = jsontext.AllowDuplicateNames(true)

func isDocument(s string) bool {
	body := strings.TrimLeft(s, " \t\r\n")
	return body != "" && (body[0] == '{' || body[0] == '[') && jsontext.Value(s).IsValid(duplicates)
}

// neutralize reports false for any string that is not a numeric document.
func (n *numberIndex) neutralize(s string) (numericDoc, bool, error) {
	if !isDocument(s) {
		return numericDoc{}, false, nil
	}
	m, err := n.saved()
	if err != nil {
		return numericDoc{}, false, err
	}
	lower := strings.ToLower(s)
	for base := rune(0x100000); base+placeholderRunes <= 0x10FFFE; base += placeholderRunes {
		if !unused(s, lower, base) {
			continue
		}
		d := numericDoc{source: s, base: base}
		edits, placeErr := d.placeholders(s)
		if placeErr != nil || len(edits) == 0 {
			return numericDoc{}, false, placeErr
		}
		d.text, d.spans = apply(s, edits), edits
		if free, matchErr := d.matchesNoPlaceholder(m); matchErr != nil || free {
			return d, matchErr == nil, matchErr
		}
	}
	return numericDoc{}, false, errWire
}

func (d *numericDoc) placeholders(doc string) ([]edit, error) {
	return scalars(doc, func(kind jsontext.Kind, raw string, at edit) ([]edit, error) {
		if kind == jsontext.KindNumber {
			text, err := quote(d.placeholder(len(d.numbers)))
			at.text = text
			d.numbers = append(d.numbers, raw)
			return []edit{at}, err
		}
		return within(raw, at.start, func(content string) ([]edit, error) {
			if !isDocument(content) {
				return nil, nil
			}
			return d.placeholders(content)
		})
	})
}

// restore puts each number back into the masked text: an unrelated number
// as its original literal, a saved one as its quoted handle. Every
// placeholder must come back exactly once, unchanged.
func (d *numericDoc) restore(masked string, number func(literal string) (string, error)) (string, error) {
	if _, err := token.Parse(masked); err == nil || masked == engine.DeletedMarker {
		return masked, nil
	}
	if !isDocument(masked) {
		return "", errWire
	}
	seen := make([]bool, len(d.numbers))
	edits, err := d.restorations(masked, seen, number)
	if err != nil {
		return "", err
	}
	result := apply(masked, edits)
	for _, ok := range seen {
		if !ok {
			return "", errWire
		}
	}
	// A masked member name must not collide with another member.
	strict := jsontext.Value(result).IsValid() || !jsontext.Value(d.source).IsValid()
	if strings.ContainsRune(result, d.base) || !strict || !jsontext.Value(result).IsValid(duplicates) {
		return "", errWire
	}
	return result, nil
}

func (d *numericDoc) restorations(doc string, seen []bool, number func(string) (string, error)) ([]edit, error) {
	return scalars(doc, func(kind jsontext.Kind, raw string, at edit) ([]edit, error) {
		if kind == jsontext.KindNumber || !strings.ContainsRune(raw, d.base) {
			return nil, nil
		}
		content, err := jsontext.AppendUnquote(nil, raw)
		if i, ok := d.index(string(content)); err == nil && ok {
			if seen[i] {
				return nil, errWire
			}
			seen[i] = true
			at.text, err = number(d.numbers[i])
			return []edit{at}, err
		}
		return within(raw, at.start, func(content string) ([]edit, error) {
			if !isDocument(content) {
				return nil, errWire
			}
			return d.restorations(content, seen, number)
		})
	})
}

// scalars calls visit for every number and string value or name of a
// valid document, with the token's source range.
func scalars(doc string, visit func(jsontext.Kind, string, edit) ([]edit, error)) ([]edit, error) {
	dec := jsontext.NewDecoder(strings.NewReader(doc), duplicates)
	var edits []edit
	for {
		switch kind := dec.PeekKind(); kind {
		case jsontext.KindInvalid:
			return edits, nil
		case jsontext.KindNumber, jsontext.KindString:
			raw, err := dec.ReadValue()
			if err != nil {
				return nil, errWire
			}
			end := int(dec.InputOffset())
			more, err := visit(kind, string(raw), edit{start: end - len(raw), end: end})
			if err != nil {
				return nil, err
			}
			edits = append(edits, more...)
		case jsontext.KindNull, jsontext.KindFalse, jsontext.KindTrue,
			jsontext.KindBeginObject, jsontext.KindEndObject, jsontext.KindBeginArray, jsontext.KindEndArray:
			if _, err := dec.ReadToken(); err != nil {
				return nil, errWire
			}
		}
	}
}

// within maps edits made to a string token's decoded content back onto the
// token's source at offset base, escaping each replacement once more. Every
// other source byte, including its escape spelling, is kept.
func within(raw string, base int, inner func(string) ([]edit, error)) ([]edit, error) {
	content, offsets, err := unquote(raw)
	if err != nil {
		return nil, err
	}
	edits, err := inner(content)
	if err != nil {
		return nil, err
	}
	for i, e := range edits {
		quoted, quoteErr := jsontext.AppendQuote(nil, e.text)
		if quoteErr != nil {
			return nil, errWire
		}
		edits[i] = edit{string(quoted[1 : len(quoted)-1]), base + offsets[e.start], base + offsets[e.end]}
	}
	return edits, nil
}

// unquote decodes a JSON string token and maps every decoded byte offset,
// plus the end, to the source offset of the unit it came from.
func unquote(raw string) (string, []int, error) {
	content, err := jsontext.AppendUnquote(nil, raw)
	if err != nil {
		return "", nil, errWire
	}
	offsets := make([]int, 0, len(content)+1)
	for i := 1; i < len(raw)-1; {
		start, size := i, 1
		switch {
		case raw[i] != '\\':
			_, size = utf8.DecodeRuneInString(raw[i:])
			i += size
		case raw[i+1] != 'u':
			i += 2
		default:
			r, next := escapedRune(raw, i)
			size, i = utf8.RuneLen(r), next
		}
		for range size {
			offsets = append(offsets, start)
		}
	}
	offsets = append(offsets, len(raw)-1)
	if len(offsets) != len(content)+1 {
		return "", nil, errWire
	}
	return string(content), offsets, nil
}

// escapedRune decodes \uXXXX at i, joining a surrogate pair; an unpaired
// surrogate decodes to U+FFFD as in the decoder.
func escapedRune(raw string, i int) (rune, int) {
	r := hexRune(raw[i+2 : i+6])
	i += 6
	if !utf16.IsSurrogate(r) {
		return r, i
	}
	if i+6 <= len(raw) && raw[i] == '\\' && raw[i+1] == 'u' {
		if pair := utf16.DecodeRune(r, hexRune(raw[i+2:i+6])); pair != utf8.RuneError {
			return pair, i + 6
		}
	}
	return utf8.RuneError, i
}

func hexRune(h string) rune {
	v, err := strconv.ParseUint(h, 16, 16)
	if err != nil {
		return utf8.RuneError
	}
	return rune(v)
}

func quote(s string) (string, error) {
	quoted, err := jsontext.AppendQuote(nil, s)
	if err != nil {
		return "", errWire
	}
	return string(quoted), nil
}

func apply(s string, edits []edit) string {
	var out strings.Builder
	copied := 0
	for _, e := range edits {
		_, _ = out.WriteString(s[copied:e.start])
		_, _ = out.WriteString(e.text)
		copied = e.end
	}
	_, _ = out.WriteString(s[copied:])
	return out.String()
}
