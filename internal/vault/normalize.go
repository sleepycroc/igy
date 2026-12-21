package vault

import (
	"regexp"
	"strings"

	"github.com/sleepycroc/igy/internal/token"
)

// Shape checks, not detection: an opaque manual registration remains
// usable as-is even when it does not have the declared type's syntax.
var (
	kinds      = [...]token.Type{token.KEY, token.PW, token.PHONE, token.EMAIL, token.RRN, token.CARD, token.NAME}
	phoneShape = regexp.MustCompile(`^\+?[0-9]+(?:[ .-]?(?:\([0-9]+\)|[0-9]+))*$`)
	cardShape  = regexp.MustCompile(`^[0-9]+(?:[ -][0-9]+)*$`)
	rrnShape   = regexp.MustCompile(`^[0-9]{6}[- ]?[0-9]{7}$`)
	emailShape = regexp.MustCompile(`^[^@\s]+@[^@\s.]+(?:\.[^@\s.]+)+$`)
	nameShape  = regexp.MustCompile(`^[\pL\pM]+(?:[\s'’-]+[\pL\pM]+)*$`)
	keyShape   = regexp.MustCompile(`^[^\s'"]+$`)
)

func normalized(kind token.Type, value string) (string, error) {
	if _, err := token.ParseType(string(kind)); err != nil {
		return "", err
	}
	if value == "" {
		return "", ErrEmpty
	}
	if form, ok := strictForm(kind, value); ok {
		return form, nil
	}
	return value, nil
}

// NumericShape reports whether the entire registration has its declared
// numeric format. Opaque manual values have no separator-stripped alias.
func NumericShape(kind token.Type, value string) bool {
	switch kind {
	case token.PHONE, token.CARD, token.RRN:
		_, ok := strictForm(kind, value)
		return ok
	case token.KEY, token.PW, token.EMAIL, token.NAME:
		return false
	}
	return false
}

// Never use a digits-only projection before checking the entire spelling.
// An embedded phone/card in an unrelated email or key is not an alias.
func strictForm(kind token.Type, value string) (string, bool) {
	form, err := token.Normalize(kind, value)
	if err != nil || form == "" {
		return "", false
	}
	raw := strings.TrimSpace(value)
	switch kind {
	case token.PW:
		return value, true
	case token.KEY:
		return form, keyShape.MatchString(form)
	case token.EMAIL:
		return form, emailShape.MatchString(raw)
	case token.NAME:
		return form, nameShape.MatchString(raw)
	case token.PHONE:
		return form, phoneShape.MatchString(raw) && len(form) >= 8 && len(form) <= 16
	case token.RRN:
		return form, rrnShape.MatchString(raw)
	case token.CARD:
		return form, cardShape.MatchString(raw) && len(form) >= 13 && len(form) <= 19
	default:
		return "", false
	}
}
