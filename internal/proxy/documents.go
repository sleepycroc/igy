package proxy

import (
	"encoding/json/jsontext"
	"fmt"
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
	text    string
	marker  string
	numbers []string
	spans   []edit
}

// An edit replaces source bytes [start,end) with text.
type edit struct {
	text       string
	start, end int
}

func isDocument(s string) bool {
	body := strings.TrimLeft(s, " \t\r\n")
	return body != "" && (body[0] == '{' || body[0] == '[') && jsontext.Value(s).IsValid()
}

// neutralize reports false for any string that is not a numeric document.
func neutralize(s string) (numericDoc, bool, error) {
	if !isDocument(s) {
		return numericDoc{}, false, nil
	}
	d := numericDoc{marker: unusedMarker(s)}
	edits, err := d.placeholders(s)
	if err != nil || len(edits) == 0 {
		return numericDoc{}, false, err
	}
	d.text, d.spans = apply(s, edits), edits
	return d, true, nil
}

// A private-use rune absent from the text, raw or escaped, delimits
// placeholders so they cannot collide with data.
func unusedMarker(s string) string {
	lower := strings.ToLower(s)
	for r := rune(0xE000); ; r++ {
		if !strings.ContainsRune(s, r) && !strings.Contains(lower, fmt.Sprintf("u%04x", r)) {
			return string(r)
		}
	}
}

func (d *numericDoc) placeholder(i int) string {
	return d.marker + strconv.FormatInt(int64(i), 26) + d.marker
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
	if strings.Contains(result, d.marker) || !jsontext.Value(result).IsValid() {
		return "", errWire
	}
	return result, nil
}

func (d *numericDoc) restorations(doc string, seen []bool, number func(string) (string, error)) ([]edit, error) {
	return scalars(doc, func(kind jsontext.Kind, raw string, at edit) ([]edit, error) {
		if kind == jsontext.KindNumber || !strings.Contains(raw, d.marker) {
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

func (d *numericDoc) index(content string) (int, bool) {
	inner, prefixed := strings.CutPrefix(content, d.marker)
	digits, suffixed := strings.CutSuffix(inner, d.marker)
	if !prefixed || !suffixed {
		return 0, false
	}
	i, err := strconv.ParseInt(digits, 26, 0)
	if err != nil || i < 0 || int(i) >= len(d.numbers) || d.placeholder(int(i)) != content {
		return 0, false
	}
	return int(i), true
}

// scalars calls visit for every number and string value or name of a
// valid document, with the token's source range.
func scalars(doc string, visit func(jsontext.Kind, string, edit) ([]edit, error)) ([]edit, error) {
	dec := jsontext.NewDecoder(strings.NewReader(doc))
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
