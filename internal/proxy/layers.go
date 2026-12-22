package proxy

import (
	"encoding/json/jsontext"
	"slices"
	"strings"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/token"
)

// record is one JSON value the text path recognises in a text: a whole
// document, a JSON Lines record or standalone quoted string, and in a tool
// result a record inside prose.
type record struct {
	value      any
	start, end int
}

func recordsIn(text string, result bool) ([]record, error) {
	var found []record
	budget := 4 * len(text)
	for pos := 0; pos < len(text); {
		start := recordStart(text, pos, result)
		if start == len(text) {
			break
		}
		pos = start + 1
		value, size := decodeRecord(text[start:], result && text[start] != '"')
		if value == nil {
			// Malformed outer brackets may contain valid inner records.
			// Bound overlapping failed parses, never forward unscanned text.
			if budget -= size; budget < 0 {
				return nil, errWire
			}
			continue
		}
		found = append(found, record{value, start, start + size})
		pos = start + size
	}
	return found, nil
}

// sameLayers reports whether masked keeps every JSON layer of text that
// masking edited inside: such a record, and in its strings each record
// they hold, at any depth, still decodes to the same shape. As on main, a
// record a saved value covers or crosses is not checked (it became, or
// went into, one handle), nor a member a repeated name shadows.
func sameLayers(text, masked string, result bool) bool {
	if whole := strings.Trim(masked, jsonSpace); whole == engine.DeletedMarker {
		return true
	} else if _, err := token.Parse(whole); err == nil {
		return true
	}
	before, err := recordsIn(text, result)
	if err != nil || len(before) == 0 {
		return err == nil
	}
	edits, aligned := alignEdits(text, masked, 0, 0, handleSpans(masked))
	if !aligned {
		// A record re-encoded from its checked value: only its count.
		after, afterErr := recordsIn(masked, result)
		return afterErr == nil && len(after) == len(before)
	}
	for _, r := range before {
		inside, touched := editedInside(edits, r)
		if !touched || !inside {
			continue
		}
		after := masked[shift(edits, r.start):shift(edits, r.end)]
		value, size := decodeRecord(after, result && after[0] != '"')
		if value == nil || size != len(after) || !sameRaw(text[r.start:r.end], after, result) {
			return false
		}
	}
	return true
}

// change is text[start:end] replaced by masked[mstart:mend].
type change struct{ start, end, mstart, mend int }

// editedInside reports whether any edit touches r and whether all those that do
// lie inside it without covering it whole.
func editedInside(edits []change, r record) (inside, touched bool) {
	inside = true
	for _, e := range edits {
		if e.start >= r.end || e.end <= r.start {
			continue
		}
		touched = true
		inside = inside && r.start <= e.start && e.end <= r.end && (e.start != r.start || e.end != r.end)
	}
	return inside, touched
}

// shift maps a text offset outside every edit to masked.
func shift(edits []change, pos int) int {
	moved := pos
	for _, e := range edits {
		if e.end <= pos {
			moved += (e.mend - e.mstart) - (e.end - e.start)
		}
	}
	return moved
}

func handleSpans(masked string) [][2]int {
	var spans [][2]int
	for _, s := range token.Scan(masked) {
		if s.Err == nil || masked[s.Start:s.End] == engine.DeletedMarker {
			spans = append(spans, [2]int{s.Start, s.End})
		}
	}
	return spans
}

// alignEdits finds which text each handle of masked replaced: the bytes
// between handles are copied from text, and a handle text already held is
// kept. Later spellings are tried when an earlier one leaves the rest
// unmatched.
func alignEdits(text, masked string, i, j int, handles [][2]int) ([]change, bool) {
	if len(handles) == 0 {
		return nil, text[i:] == masked[j:]
	}
	start, end := handles[0][0], handles[0][1]
	if !strings.HasPrefix(text[i:], masked[j:start]) {
		return nil, false
	}
	i += start - j
	if strings.HasPrefix(text[i:], masked[start:end]) {
		if rest, ok := alignEdits(text, masked, i+end-start, end, handles[1:]); ok {
			return rest, true
		}
	}
	next := masked[end:]
	if len(handles) > 1 {
		next = masked[end:handles[1][0]]
	}
	for stop := i + 1; stop <= len(text); stop++ {
		if !strings.HasPrefix(text[stop:], next) {
			continue
		}
		if rest, ok := alignEdits(text, masked, stop, end, handles[1:]); ok {
			return append([]change{{i, stop, start, end}}, rest...), true
		}
	}
	return nil, false
}

// sameRaw compares two JSON values, the second the first with handles
// spliced in: members and items pair by position, so a handle's own text
// never decides which values are compared. Masking may change strings and
// member names, never numbers, literals or structure; a member a later one
// of the same name shadows is not compared, as main never decoded it.
func sameRaw(a, b string, result bool) bool {
	ka, namesA, itemsA, okA := members(a)
	kb, namesB, itemsB, okB := members(b)
	if !okA || !okB || ka != kb || len(itemsA) != len(itemsB) {
		return false
	}
	switch ka {
	case jsontext.KindString:
		return sameString(a, b, result)
	case jsontext.KindBeginObject, jsontext.KindBeginArray:
		for i := range itemsA {
			if namesA != nil && shadowed(namesA, i) {
				continue
			}
			if namesA != nil && !sameString(namesA[i], namesB[i], result) || !sameRaw(itemsA[i], itemsB[i], result) {
				return false
			}
		}
	case jsontext.KindInvalid, jsontext.KindNull, jsontext.KindFalse, jsontext.KindTrue, jsontext.KindNumber,
		jsontext.KindEndObject, jsontext.KindEndArray:
	}
	return true
}

// sameString compares two string tokens: equal content, or content whose
// JSON layers masking kept.
func sameString(a, b string, result bool) bool {
	x, errX := jsontext.AppendUnquote(nil, a)
	y, errY := jsontext.AppendUnquote(nil, b)
	return errX == nil && errY == nil && (string(x) == string(y) || sameLayers(string(x), string(y), result))
}

// members splits a JSON value: an object into its raw names and values, an
// array into its raw items; a scalar has neither.
func members(raw string) (kind jsontext.Kind, names, items []string, ok bool) {
	d := jsontext.NewDecoder(strings.NewReader(raw), duplicates)
	kind = d.PeekKind()
	if kind != '{' && kind != '[' {
		_, err := d.ReadValue()
		return kind, nil, nil, err == nil
	}
	if _, err := d.ReadToken(); err != nil {
		return kind, nil, nil, false
	}
	for d.PeekKind() != '}' && d.PeekKind() != ']' {
		if kind == '{' {
			name, err := d.ReadValue()
			if err != nil {
				return kind, nil, nil, false
			}
			names = append(names, string(name))
		}
		item, err := d.ReadValue()
		if err != nil {
			return kind, nil, nil, false
		}
		items = append(items, string(item))
	}
	_, err := d.ReadToken()
	return kind, names, items, err == nil
}

// shadowed reports whether a later member has the same decoded name.
func shadowed(names []string, i int) bool {
	name, err := jsontext.AppendUnquote(nil, names[i])
	return err == nil && slices.ContainsFunc(names[i+1:], func(other string) bool {
		later, laterErr := jsontext.AppendUnquote(nil, other)
		return laterErr == nil && string(later) == string(name)
	})
}
