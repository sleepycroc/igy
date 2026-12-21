package proxy

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

// Only scalar generation controls at the request root are exempt. The same
// field names inside schemas, extensions and history carry model data.
func takeControls(body object) object {
	controls := make(object)
	for _, key := range []string{
		"max_tokens", "max_output_tokens", "max_completion_tokens", "temperature",
		"top_p", "top_k", "n", "seed", "frequency_penalty", "presence_penalty",
	} {
		if number, ok := body[key].(json.Number); ok {
			controls[key] = number
			delete(body, key)
		}
	}
	return controls
}

// numberIndex maps complete JSON number literals to saved handles. It is a
// read-only view of the store: numbers are never detected or registered.
type numberIndex struct {
	exact   func(string) string
	aliases map[string]savedNumber
	saved   func() (*matcher, error)
}

// savedNumber is a handle and a spelling the store already holds for it.
type savedNumber struct{ handle, spelling string }

func (n *numberIndex) lookup(literal string) (savedNumber, bool) {
	if n == nil {
		return savedNumber{}, false
	}
	if h := n.exact(literal); h != "" {
		return savedNumber{h, literal}, true
	}
	alias, ok := n.aliases[literal]
	return alias, ok
}

// Mask the stored spelling like any text so a number gets the same handle
// and notices as its quoted form, without reserving a new spelling.
func (s savedNumber) mask(text func(string) (string, error)) (string, error) {
	masked, err := text(s.spelling)
	if err != nil {
		return "", err
	}
	if _, parseErr := token.Parse(masked); parseErr == nil {
		return masked, nil
	}
	return s.handle, nil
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
		exact: exact, aliases: make(map[string]savedNumber),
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
			n.aliases[alias] = savedNumber{entry.Token, r.Value}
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
