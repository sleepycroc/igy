package proxy

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

// Only scalar generation controls at the request root stay outside
// masking; they are never rewritten. One equal to a saved value refuses
// the request. The same names elsewhere carry model data and are masked.
func (n *numberIndex) takeControls(body object) (object, error) {
	controls := make(object)
	for _, key := range []string{
		"frequency_penalty", "max_completion_tokens", "max_output_tokens", "max_tokens", "n",
		"presence_penalty", "seed", "temperature", "top_k", "top_p",
	} {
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

// controlError refuses a request whose root generation control equals a
// saved value. Controls are never rewritten, so it cannot be masked.
type controlError struct{ field string }

func (e *controlError) Error() string { return "saved value in request field " + e.field }

// numberIndex maps complete JSON number literals to saved handles. It is a
// read-only view of the store: numbers are never detected or registered.
type numberIndex struct {
	exact   func(string) string
	aliases map[string]string
	saved   func() (*matcher, error)
}

func (n *numberIndex) lookup(literal string) string {
	if h := n.exact(literal); h != "" {
		return h
	}
	return n.aliases[literal]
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
	doc, ok, err := neutralize(s)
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
	exact, err := x.vault.ExactAliases(ctx)
	if err != nil {
		return nil, err
	}
	list, err := x.vault.List(ctx)
	if err != nil {
		return nil, err
	}
	n := &numberIndex{
		exact: exact, aliases: make(map[string]string),
		saved: func() (*matcher, error) { return x.savedMatcher(ctx) },
	}
	for _, entry := range list {
		switch entry.Type {
		case token.PHONE, token.CARD, token.RRN:
		case token.KEY, token.PW, token.EMAIL, token.NAME:
			continue
		}
		if !entry.DeletedAt.IsZero() {
			continue
		}
		r, resolveErr := x.vault.Resolve(ctx, entry.Token)
		if resolveErr != nil {
			return nil, resolveErr
		}
		if r.Status != vault.Live {
			continue
		}
		if alias := numericAlias(entry.Type, r.Value); alias != "" {
			n.aliases[alias] = entry.Token
		}
	}
	return n, nil
}

var separators = strings.NewReplacer("(", "", ")", "", " ", "", "-", "")

// A separator-stripped spelling is an alias only when the whole saved value
// has its type's shape and the digits pass that type's validator. A phone's
// decimal point is not a separator, so it stays in the number literal.
func numericAlias(kind token.Type, value string) string {
	raw := strings.TrimSpace(value)
	if !vault.NumericShape(kind, raw) {
		return ""
	}
	literal := separators.Replace(strings.TrimPrefix(raw, "+"))
	digits := strings.ReplaceAll(literal, ".", "")
	switch kind {
	case token.PHONE:
		if len(digits) >= 8 && strings.Count(literal, ".") <= 1 {
			return literal
		}
	case token.CARD:
		if len(digits) >= 13 && len(digits) <= 19 && detect.Luhn(digits) {
			return digits
		}
	case token.RRN:
		if validRRN(digits) {
			return digits
		}
	case token.KEY, token.PW, token.EMAIL, token.NAME:
	}
	return ""
}

func validRRN(digits string) bool {
	if len(digits) != 13 {
		return false
	}
	sum := 0
	for i := range 12 {
		sum += int(digits[i]-'0') * (i%8 + 2)
	}
	return (11-sum%11)%10 == int(digits[12]-'0')
}
