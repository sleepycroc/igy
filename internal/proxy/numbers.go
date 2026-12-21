package proxy

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
)

// Every top-level scalar number of a request body is a request control
// (max_tokens, seed, top_logprobs, ...). Controls are never rewritten: one
// equal to a saved value refuses the request, any other passes unchanged.
func (n *numberIndex) takeControls(body object) (object, error) {
	controls := make(object)
	for _, key := range slices.Sorted(maps.Keys(body)) {
		number, ok := body[key].(json.Number)
		if !ok {
			continue
		}
		if n.lookup(string(number)) != "" {
			return nil, &controlError{key}
		}
		controls[key] = number
		delete(body, key)
	}
	return controls, nil
}

// controlError refuses a request whose top-level control equals a saved
// value. Controls are never rewritten, so it cannot be masked.
type controlError struct{ field string }

func (e *controlError) Error() string { return "saved value in request field " + e.field }

// numberIndex maps complete JSON number literals to saved handles. It is a
// read-only view of the store: numbers are never detected or registered.
type numberIndex struct {
	owner func(string) string
	saved func() (*matcher, error)
}

func (n *numberIndex) lookup(literal string) string {
	return n.owner(literal)
}

// number replaces a saved native number with its handle. The handle alone
// goes through the text path, which only annotates it.
func (n *numberIndex) number(visit func(string) (string, error)) func(json.Number) (any, error) {
	return func(literal json.Number) (any, error) {
		h := n.lookup(string(literal))
		if h == "" {
			return literal, nil
		}
		if _, err := visit(h); err != nil {
			return nil, err
		}
		return h, nil
	}
}

// documentValue masks one model-bound string. A numeric document goes
// through the text path with placeholders for its numbers, so every other
// byte is treated exactly as before; the numbers then return unchanged or,
// when saved, as quoted handles.
func (mask textMask) documentValue(n *numberIndex, s string) (string, error) {
	doc, ok, err := n.neutralize(s)
	if err != nil || !ok {
		if err != nil {
			return "", err
		}
		return mask.text(s)
	}
	if err = n.crossesNumber(s, doc.spans); err != nil {
		return "", err
	}
	masked, err := mask.text(doc.text)
	if err != nil {
		return "", err
	}
	return doc.restore(masked, func(literal string) (string, error) {
		h := n.lookup(literal)
		if h == "" {
			return literal, nil
		}
		if _, textErr := mask.text(h); textErr != nil {
			return "", textErr
		}
		return quote(h)
	})
}

// The text path never sees numbers, so it cannot catch a saved value that
// begins or ends inside one, as in [1,"ab"]. Such a value cannot be
// masked without changing the document's structure; refuse it. A value
// wholly inside a number is left alone unless it is the whole number.
func (n *numberIndex) crossesNumber(s string, numbers []edit) error {
	m, err := n.saved()
	if err != nil {
		return err
	}
	hits, err := m.find(s, true)
	if err != nil {
		return err
	}
	for _, hit := range hits {
		for _, number := range numbers {
			overlaps := hit.start < number.end && number.start < hit.end
			inside := number.start <= hit.start && hit.end <= number.end
			if overlaps && !inside {
				return errWire
			}
		}
	}
	return nil
}

func (x *exchange) numberIndex(ctx context.Context) (*numberIndex, error) {
	owner, err := x.vault.SavedNumbers(ctx)
	if err != nil {
		return nil, err
	}
	return &numberIndex{owner: owner, saved: func() (*matcher, error) { return x.savedMatcher(ctx) }}, nil
}
