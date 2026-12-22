package proxy

import (
	"encoding/json/jsontext"
	"errors"
	"io"
	"slices"
	"strings"

	"github.com/sleepycroc/igy/internal/token"
)

// sameStructure reports whether a masked document parses as its source:
// the same structure, arity and literals; each number unchanged, or made a
// handle where the document path edits in place; and in every object
// member names equal after masking exactly when they were equal before, so
// no member is split from or merged into another. Strings may change, but
// a string holding a document must still hold one of the same structure
// (or be a single handle). With ordered set, members correspond in source
// order, as the document path edits in place; otherwise in any order,
// since the text path re-encodes documents. Both comparisons are linear
// apart from sorting, with no size limit.
func sameStructure(source, masked string, ordered bool) bool {
	if source == masked {
		return true
	}
	if !ordered {
		return sameUnordered(source, masked, nil)
	}
	return sameOrdered(source, masked, false)
}

// Tolerant records can have an unpaired surrogate. Read all occurrences
// (including shadowed strings) under the same rules on both sides.
func sameOrdered(source, masked string, tolerant bool) bool {
	in := jsontext.NewDecoder(strings.NewReader(source), duplicates, jsontext.AllowInvalidUTF8(tolerant))
	out := jsontext.NewDecoder(strings.NewReader(masked), duplicates, jsontext.AllowInvalidUTF8(tolerant))
	var objects []nameMap
	for {
		a, errA := in.ReadToken()
		b, errB := out.ReadToken()
		if errA != nil || errB != nil {
			return errors.Is(errA, io.EOF) && errors.Is(errB, io.EOF)
		}
		if !sameToken(a, b, tolerant) {
			return false
		}
		kind, length := in.StackIndex(in.StackDepth())
		switch {
		case kind == jsontext.KindBeginObject && length%2 == 1:
			if !objects[len(objects)-1].pair(a.String(), b.String()) {
				return false
			}
		case a.Kind() == jsontext.KindBeginObject:
			objects = append(objects, nameMap{map[string]string{}, map[string]string{}})
		case a.Kind() == jsontext.KindEndObject:
			objects = objects[:len(objects)-1]
		}
	}
}

// sameUnordered compares two documents in any member order. A string whose
// whole decoded content saved reports as one saved value counts as plain
// text: masking turns it into a handle however it is shaped.
func sameUnordered(source, masked string, saved func(string) bool) bool {
	a, okA := canonical(source, saved)
	b, okB := canonical(masked, saved)
	return okA && okB && a == b
}

func sameToken(a, b jsontext.Token, tolerant bool) bool {
	switch a.Kind() {
	case jsontext.KindNumber:
		return b.Kind() == jsontext.KindNumber && a.String() == b.String() || isHandle(b)
	case jsontext.KindString:
		if tolerant && b.Kind() == jsontext.KindString && a.String() != b.String() && !handle(b.String()) {
			text := strings.TrimLeft(a.String(), jsonSpace)
			if text != "" && (text[0] == '[' || text[0] == '{') &&
				jsontext.Value(text).IsValid(duplicates, jsontext.AllowInvalidUTF8(true)) {
				return sameOrdered(text, b.String(), true)
			}
		}
		return b.Kind() == jsontext.KindString && sameContent(a.String(), b.String())
	case jsontext.KindInvalid, jsontext.KindNull, jsontext.KindFalse, jsontext.KindTrue,
		jsontext.KindBeginObject, jsontext.KindEndObject, jsontext.KindBeginArray, jsontext.KindEndArray:
	}
	return a.Kind() == b.Kind()
}

// sameContent compares a string's content within an ordered comparison: a
// numeric document is edited in place and compared in order; a document
// without numbers is the text path's and is compared in any order.
func sameContent(source, masked string) bool {
	if !isDocument(source) || handle(masked) {
		return true
	}
	return sameStructure(source, masked, numericDocument(source))
}

func isHandle(t jsontext.Token) bool {
	return t.Kind() == jsontext.KindString && handle(t.String())
}

func handle(s string) bool {
	_, err := token.Parse(s)
	return err == nil
}

// nameMap pairs the decoded names of one object before and after masking;
// it fails as soon as one source name maps to two output names or two
// source names map to one.
type nameMap struct{ forward, back map[string]string }

func (m nameMap) pair(source, masked string) bool {
	if prior, seen := m.forward[source]; seen && prior != masked {
		return false
	}
	if prior, seen := m.back[masked]; seen && prior != source {
		return false
	}
	m.forward[source], m.back[masked] = masked, source
	return true
}

// canonical writes a document's structure so that two documents equal up to
// member order, string values and repeated names' spelling get the same
// text: numbers and literals as they are, a string as s (or the canonical
// form of the document it holds), arrays in order, and each object as its
// members grouped by name, every group and its values sorted.
func canonical(doc string, saved func(string) bool) (string, bool) {
	if !isDocument(doc) {
		return "", false
	}
	d := jsontext.NewDecoder(strings.NewReader(doc), duplicates)
	var b strings.Builder
	if canonicalValue(d, &b, saved) != nil {
		return "", false
	}
	return b.String(), true
}

func canonicalValue(d *jsontext.Decoder, b *strings.Builder, saved func(string) bool) error {
	tok, err := d.ReadToken()
	if err != nil {
		return errWire
	}
	switch kind := tok.Kind(); kind {
	case jsontext.KindBeginArray:
		_ = b.WriteByte('[')
		for d.PeekKind() != jsontext.KindEndArray {
			if err = canonicalValue(d, b, saved); err != nil {
				return err
			}
			_ = b.WriteByte(',')
		}
		_, err = d.ReadToken()
		_ = b.WriteByte(']')
		return err
	case jsontext.KindBeginObject:
		return canonicalObject(d, b, saved)
	case jsontext.KindString:
		_, _ = b.WriteString(canonicalText(tok.String(), saved))
	case jsontext.KindNumber:
		_, _ = b.WriteString("n" + tok.String())
	case jsontext.KindNull, jsontext.KindFalse, jsontext.KindTrue:
		_, _ = b.WriteString(kind.String())
	case jsontext.KindInvalid, jsontext.KindEndObject, jsontext.KindEndArray:
		return errWire
	}
	return nil
}

func canonicalObject(d *jsontext.Decoder, b *strings.Builder, saved func(string) bool) error {
	groups := make(map[string][]string)
	names := make(map[string]string)
	for d.PeekKind() != jsontext.KindEndObject {
		tok, err := d.ReadToken()
		if err != nil {
			return errWire
		}
		name := tok.String()
		var value strings.Builder
		if err = canonicalValue(d, &value, saved); err != nil {
			return err
		}
		groups[name] = append(groups[name], value.String())
		names[name] = canonicalText(name, saved)
	}
	if _, err := d.ReadToken(); err != nil {
		return errWire
	}
	parts := make([]string, 0, len(groups))
	for name, values := range groups {
		slices.Sort(values)
		parts = append(parts, names[name]+"("+strings.Join(values, ",")+")")
	}
	slices.Sort(parts)
	_, _ = b.WriteString("{" + strings.Join(parts, ";") + "}")
	return nil
}

func canonicalText(s string, saved func(string) bool) string {
	if saved != nil && saved(s) {
		return "s"
	}
	if inner, ok := canonical(s, saved); ok {
		return "d" + inner
	}
	return "s"
}
