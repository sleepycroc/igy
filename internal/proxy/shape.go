package proxy

import (
	"encoding/json/jsontext"
	"strings"

	"github.com/sleepycroc/igy/internal/token"
)

// sameStructure reports whether a masked document parses as its source:
// the same structure, arity and literals; each number unchanged or made a
// handle; and in every object a one-to-one pairing of members in which
// names are equal after masking exactly when they were equal before, so no
// member is split from or merged into another. Strings may change, but a
// string holding a document must still hold one of the same structure (or
// be a single handle). With ordered set, members pair in source order, as
// the document path edits in place; otherwise in any order, since the text
// path re-encodes documents. Within an ordered comparison, a nested
// document without numbers is still compared in any order: the text path
// owns it.
func sameStructure(source, masked string, ordered bool) bool {
	a, okA := parseTree(source)
	b, okB := parseTree(masked)
	budget := 1 << 16
	return okA && okB && sameTree(a, b, ordered, &budget)
}

// tree is a parsed JSON value that keeps member order and repeated names.
type tree struct {
	text  string
	names []string
	kids  []tree
	kind  jsontext.Kind
}

func parseTree(doc string) (tree, bool) {
	if !isDocument(doc) {
		return tree{}, false
	}
	d := jsontext.NewDecoder(strings.NewReader(doc), duplicates)
	t, err := readTree(d)
	return t, err == nil
}

func readTree(d *jsontext.Decoder) (tree, error) {
	tok, err := d.ReadToken()
	if err != nil {
		return tree{}, errWire
	}
	t := tree{kind: tok.Kind(), text: tok.String()}
	if t.kind != jsontext.KindBeginObject && t.kind != jsontext.KindBeginArray {
		return t, nil
	}
	for d.PeekKind() != jsontext.KindEndObject && d.PeekKind() != jsontext.KindEndArray {
		if t.kind == jsontext.KindBeginObject {
			name, nameErr := d.ReadToken()
			if nameErr != nil {
				return tree{}, errWire
			}
			t.names = append(t.names, name.String())
		}
		kid, kidErr := readTree(d)
		if kidErr != nil {
			return tree{}, kidErr
		}
		t.kids = append(t.kids, kid)
	}
	if _, err = d.ReadToken(); err != nil {
		return tree{}, errWire
	}
	return t, nil
}

func sameTree(a, b tree, ordered bool, budget *int) bool {
	if *budget--; *budget < 0 {
		return false
	}
	switch a.kind {
	case jsontext.KindNumber:
		return b.kind == jsontext.KindNumber && a.text == b.text || b.kind == jsontext.KindString && handle(b.text)
	case jsontext.KindString:
		return b.kind == jsontext.KindString && sameText(a.text, b.text, ordered, budget)
	case jsontext.KindBeginArray:
		return b.kind == a.kind && sameItems(a.kids, b.kids, ordered, budget)
	case jsontext.KindBeginObject:
		return b.kind == a.kind && len(a.kids) == len(b.kids) &&
			pairMembers(a, b, ordered, budget, make([]int, 0, len(a.kids)), make([]bool, len(b.kids)))
	case jsontext.KindInvalid, jsontext.KindNull, jsontext.KindFalse, jsontext.KindTrue,
		jsontext.KindEndObject, jsontext.KindEndArray:
	}
	return a.kind == b.kind
}

func sameItems(a, b []tree, ordered bool, budget *int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !sameTree(a[i], b[i], ordered, budget) {
			return false
		}
	}
	return true
}

// pairMembers extends a pairing of a's first members (pairs[i] is the
// member of b paired with a's member i) one member at a time, backtracking
// when unordered.
func pairMembers(a, b tree, ordered bool, budget *int, pairs []int, used []bool) bool {
	i := len(pairs)
	if i == len(a.kids) {
		return true
	}
	for k := range b.kids {
		if used[k] || ordered && k != i || !pairable(a, b, i, k, pairs, ordered, budget) {
			continue
		}
		used[k] = true
		if pairMembers(a, b, ordered, budget, append(pairs, k), used) {
			return true
		}
		used[k] = false
	}
	return false
}

func pairable(a, b tree, i, k int, pairs []int, ordered bool, budget *int) bool {
	for j, paired := range pairs {
		if (a.names[i] == a.names[j]) != (b.names[k] == b.names[paired]) {
			return false
		}
	}
	return sameText(a.names[i], b.names[k], ordered, budget) && sameTree(a.kids[i], b.kids[k], ordered, budget)
}

// sameText compares two strings: free text may change, a string holding a
// document must keep its structure or become a single handle.
func sameText(a, b string, ordered bool, budget *int) bool {
	if !isDocument(a) || handle(b) {
		return true
	}
	x, okA := parseTree(a)
	y, okB := parseTree(b)
	return okA && okB && sameTree(x, y, ordered && numericDocument(a), budget)
}

func handle(s string) bool {
	_, err := token.Parse(s)
	return err == nil
}
