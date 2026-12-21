package proxy

import (
	"encoding/json/jsontext"
	"sort"
	"strings"
)

// numericDocument reports whether a string's entire content is a JSON
// object or array holding a number token, directly or in a string member
// that is such a document itself.
func (n *numberIndex) numericDocument(s string) bool {
	body := strings.TrimLeft(s, " \t\r\n")
	if n == nil || body == "" || (body[0] != '{' && body[0] != '[') || !jsontext.Value(s).IsValid() {
		return false
	}
	d := jsontext.NewDecoder(strings.NewReader(s))
	for {
		switch d.PeekKind() {
		case jsontext.KindInvalid:
			return false
		case jsontext.KindNumber:
			return true
		case jsontext.KindString:
			raw, err := d.ReadValue()
			if err != nil {
				return false
			}
			inner, err := jsontext.AppendUnquote(nil, raw)
			if err == nil && n.numericDocument(string(inner)) {
				return true
			}
		case jsontext.KindNull, jsontext.KindFalse, jsontext.KindTrue,
			jsontext.KindBeginObject, jsontext.KindEndObject, jsontext.KindBeginArray, jsontext.KindEndArray:
			if _, err := d.ReadToken(); err != nil {
				return false
			}
		}
	}
}

// documentValue masks one model-bound string. Strings without a numeric
// document keep the text path unchanged. A numeric document is walked as a
// tree instead: saved numbers become quoted handles, strings are masked one
// by one, and only changed scalars are spliced back at their offsets, so
// structure, whitespace, escapes and other literals stay as sent.
func (mask textMask) documentValue(n *numberIndex, s string) (string, error) {
	if !n.numericDocument(s) {
		return mask.text(s)
	}
	w := docWalk{mask: mask, n: n, src: s}
	d := jsontext.NewDecoder(strings.NewReader(s))
	for {
		switch kind := d.PeekKind(); kind {
		case jsontext.KindInvalid:
			return w.finish()
		case jsontext.KindBeginObject, jsontext.KindEndObject, jsontext.KindBeginArray, jsontext.KindEndArray:
			if _, err := d.ReadToken(); err != nil {
				return "", errWire
			}
		case jsontext.KindNull, jsontext.KindFalse, jsontext.KindTrue, jsontext.KindString, jsontext.KindNumber:
			raw, err := d.ReadValue()
			if err != nil {
				return "", errWire
			}
			end := int(d.InputOffset())
			if scalarErr := w.scalar(kind, string(raw), interval{end - len(raw), end}); scalarErr != nil {
				return "", scalarErr
			}
		}
	}
}

// docWalk rebuilds a document from its source, rewriting changed scalars.
type docWalk struct {
	mask    textMask
	n       *numberIndex
	src     string
	out     []byte
	scalars []interval
	copied  int
}

func (w *docWalk) scalar(kind jsontext.Kind, raw string, at interval) error {
	switch kind {
	case jsontext.KindNumber:
		w.scalars = append(w.scalars, at)
		saved, ok := w.n.lookup(raw)
		if !ok {
			return nil
		}
		safe, err := saved.mask(w.mask.text)
		if err != nil {
			return err
		}
		return w.splice(at, safe)
	case jsontext.KindString:
		w.scalars = append(w.scalars, interval{at.start + 1, at.end - 1})
		inner, err := jsontext.AppendUnquote(nil, raw)
		if err != nil {
			return errWire
		}
		safe, err := w.mask.documentValue(w.n, string(inner))
		if err != nil || safe == string(inner) {
			return err
		}
		return w.splice(at, safe)
	case jsontext.KindNull, jsontext.KindFalse, jsontext.KindTrue:
		w.scalars = append(w.scalars, at)
		// A literal cannot become a string, so a saved one is refused.
		if w.n.exact(raw) != "" {
			return errWire
		}
		return nil
	case jsontext.KindInvalid, jsontext.KindBeginObject, jsontext.KindEndObject,
		jsontext.KindBeginArray, jsontext.KindEndArray:
	}
	return errWire
}

func (w *docWalk) splice(at interval, safe string) error {
	quoted, err := jsontext.AppendQuote(nil, safe)
	if err != nil {
		return errWire
	}
	w.out = append(append(w.out, w.src[w.copied:at.start]...), quoted...)
	w.copied = at.end
	return nil
}

func (w *docWalk) finish() (string, error) {
	if err := w.n.withinScalars(w.src, w.scalars); err != nil {
		return "", err
	}
	if w.copied == 0 {
		return w.src, nil
	}
	result := append(w.out, w.src[w.copied:]...)
	// A masked member name can collide with another member of its object.
	if !jsontext.Value(result).IsValid() {
		return "", errWire
	}
	return string(result), nil
}

type interval struct{ start, end int }

// A saved value spanning several tokens, or including a string's quotes,
// cannot be masked without changing the document's structure. Values
// inside one scalar are masked with it or, inside a number, left alone.
func (n *numberIndex) withinScalars(doc string, scalars []interval) error {
	m, err := n.saved()
	if err != nil {
		return err
	}
	hits, err := m.find(doc, true)
	if err != nil {
		return err
	}
	for _, hit := range hits {
		i := sort.Search(len(scalars), func(i int) bool { return scalars[i].end >= hit.end })
		if i == len(scalars) || scalars[i].start > hit.start {
			return errWire
		}
	}
	return nil
}
