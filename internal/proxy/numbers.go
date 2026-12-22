package proxy

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"maps"
	"slices"
)

// control holds a top-level scalar number of a request body (max_tokens,
// seed, top_logprobs, any vendor field) during masking. Its member name is
// masked like any name; the number itself is never rewritten.
type control json.Number

func wrapControls(body object) {
	for key, value := range body {
		if number, ok := value.(json.Number); ok {
			body[key] = control(number)
		}
	}
}

// A control equal to a saved value refuses the request; any other control
// is put back unchanged.
func (n *numberIndex) unwrapControls(body object) error {
	for _, key := range slices.Sorted(maps.Keys(body)) {
		number, ok := body[key].(control)
		if !ok {
			continue
		}
		if n.lookup(string(number)) != "" {
			return &controlError{key}
		}
		body[key] = json.Number(number)
	}
	return nil
}

// controlError refuses a request whose top-level control equals a saved
// value. Controls are never rewritten, so it cannot be masked.
type controlError struct{ field string }

func (e *controlError) Error() string { return "saved value in request field " + e.field }

// numberIndex maps complete JSON number literals to saved handles. It is a
// read-only view of the store: numbers are never detected or registered.
type numberIndex struct {
	owner func(string) string
	load  func() (func(string) string, error)
	saved func() (*matcher, error)
	// pending maps each document pass 1 masked to the source of every string
	// that masked to it, so each is checked against its own source. igy
	// appends its notices only after pass 2, so pass 2 sees exactly these
	// strings; unmasked lists the numbers of documents that took the text
	// path.
	pending  map[string][]string
	unmasked []string
}

func (x *exchange) numberIndex(ctx context.Context) (*numberIndex, error) {
	load := func() (func(string) string, error) { return x.vault.SavedNumbers(ctx) }
	owner, err := load()
	if err != nil {
		return nil, err
	}
	return &numberIndex{
		owner: owner, load: load, pending: make(map[string][]string),
		saved: func() (*matcher, error) { return x.savedMatcher(ctx) },
	}, nil
}

func (n *numberIndex) lookup(literal string) string {
	return n.owner(literal)
}

func (n *numberIndex) isSaved(literal string) bool {
	return n.lookup(literal) != ""
}

// numberPass is pass 2 over a whole request whose strings are all masked.
// The index is read again first, so a spelling the store accepted from
// text earlier in this same request counts. Names and strings other than
// remembered documents are not touched again.
func (n *numberIndex) numberPass(body any) (any, error) {
	owner, err := n.load()
	if err != nil {
		return nil, err
	}
	n.owner = owner
	for _, literal := range n.unmasked {
		if n.lookup(literal) != "" {
			return nil, errWire
		}
	}
	if root := obj(body); root != nil {
		if err = n.unwrapControls(root); err != nil {
			return nil, err
		}
	}
	return n.numbers(body)
}

func (n *numberIndex) numbers(v any) (any, error) {
	var err error
	switch t := v.(type) {
	case json.Number:
		if handle := n.lookup(string(t)); handle != "" {
			return handle, nil
		}
	case string:
		return n.documentNumbers(t)
	case []any:
		for i := range t {
			if t[i], err = n.numbers(t[i]); err != nil {
				return nil, err
			}
		}
	case object:
		for key := range t {
			if t[key], err = n.numbers(t[key]); err != nil {
				return nil, err
			}
		}
	}
	return v, nil
}

// documentNumbers is pass 2: saved numbers in a document pass 1 masked
// become quoted handles, including in nested serialized members. A result
// that does not parse as each of its sources does (two names made equal,
// say) is refused. Any other string is untouched.
func (n *numberIndex) documentNumbers(s string) (string, error) {
	sources := n.pending[s]
	if sources == nil {
		return s, nil
	}
	edits, err := numberEdits(s, n.savedNumber)
	if err != nil {
		return "", err
	}
	result := apply(s, edits)
	for _, source := range sources {
		if !sameStructure(source, result, true) {
			return "", errWire
		}
	}
	return result, nil
}

// savedNumber spells a saved number as its quoted handle, any other as is.
func (n *numberIndex) savedNumber(literal string) (string, error) {
	if handle := n.lookup(literal); handle != "" {
		return quote(handle)
	}
	return "", nil
}

// numberEdits rewrites the number tokens of a document, nested serialized
// documents included, as spell says; an empty spelling keeps the number.
func numberEdits(doc string, spell func(string) (string, error)) ([]edit, error) {
	values, err := scalarsOf(doc)
	if err != nil {
		return nil, err
	}
	var edits []edit
	for _, v := range values {
		switch v.kind {
		case jsontext.KindNumber:
			text, spellErr := spell(v.raw)
			if spellErr != nil {
				return nil, spellErr
			}
			if text != "" {
				edits = append(edits, edit{text, v.start, v.end})
			}
		case jsontext.KindString:
			content, offsets, unquoteErr := unquote(v.raw)
			if unquoteErr != nil {
				return nil, unquoteErr
			}
			if !numericDocument(content) {
				continue
			}
			inner, innerErr := numberEdits(content, spell)
			if innerErr != nil {
				return nil, innerErr
			}
			more, withinErr := within(v.start, offsets, inner)
			if withinErr != nil {
				return nil, withinErr
			}
			edits = append(edits, more...)
		case jsontext.KindInvalid, jsontext.KindNull, jsontext.KindFalse, jsontext.KindTrue,
			jsontext.KindBeginObject, jsontext.KindEndObject, jsontext.KindBeginArray, jsontext.KindEndArray:
		}
	}
	return edits, nil
}
