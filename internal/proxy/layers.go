package proxy

import (
	"encoding/json"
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
		return sameRecords(before, masked, result)
	}
	for _, r := range before {
		inside, touched := editedInside(edits, r)
		if !touched || !inside {
			continue
		}
		after := masked[shift(edits, r.start):shift(edits, r.end)]
		value, size := decodeRecord(after, result && after[0] != '"')
		if value == nil || size != len(after) || !sameShape(r.value, value, result) {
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

// sameRecords compares records in order when masked is not text with
// handles spliced in (a record re-encoded from its decoded value).
func sameRecords(before []record, masked string, result bool) bool {
	after, err := recordsIn(masked, result)
	if err != nil || len(after) != len(before) {
		return false
	}
	for i := range before {
		if !sameShape(before[i].value, after[i].value, result) {
			return false
		}
	}
	return true
}

// sameShape compares two decoded values kind by kind: masking may change
// strings and member names, never numbers, literals or structure.
func sameShape(a, b any, result bool) bool {
	switch x := a.(type) {
	case string:
		y, ok := b.(string)
		return ok && (x == y || sameLayers(x, y, result))
	case json.Number:
		_, ok := b.(json.Number)
		return ok
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for i := range x {
			if !sameShape(x[i], y[i], result) {
				return false
			}
		}
		return true
	case object:
		return sameMembers(x, b, result)
	}
	return a == b
}

// sameMembers pairs members by name; members whose names masking changed
// are paired in name order.
func sameMembers(x object, b any, result bool) bool {
	y, ok := b.(object)
	if !ok || len(x) != len(y) {
		return false
	}
	var gone, added []string
	for name, v := range x {
		w, kept := y[name]
		if !kept {
			gone = append(gone, name)
			continue
		}
		if !sameShape(v, w, result) {
			return false
		}
	}
	for name := range y {
		if _, kept := x[name]; !kept {
			added = append(added, name)
		}
	}
	slices.Sort(gone)
	slices.Sort(added)
	for i := range gone {
		if !sameShape(x[gone[i]], y[added[i]], result) {
			return false
		}
	}
	return true
}
