// Package token defines igy vault handles and the lookup forms of real values.
package token

import (
	"errors"
	"strings"
	"unicode"
)

// Type identifies a value's normalization and restore policy.
type Type string

// The complete set of wire types.
const (
	KEY   Type = "KEY"
	PW    Type = "PW"
	PHONE Type = "PHONE"
	EMAIL Type = "EMAIL"
	RRN   Type = "RRN"
	CARD  Type = "CARD"
	NAME  Type = "NAME"
)

// ErrInvalidType indicates a value outside the closed set of wire types.
var ErrInvalidType = errors.New("token: invalid type")

// ParseType accepts only the exact uppercase wire spelling.
func ParseType(raw string) (Type, error) {
	switch kind := Type(raw); kind {
	case KEY, PW, PHONE, EMAIL, RRN, CARD, NAME:
		return kind, nil
	default:
		return "", ErrInvalidType
	}
}

// Normalize returns a lookup key, not a replacement for the original value.
// Callers identify values first; domestic phone numbers are assumed Korean.
func Normalize(kind Type, value string) (string, error) {
	switch kind {
	case PW:
		return value, nil
	case KEY:
		return strings.TrimFunc(value, func(r rune) bool {
			return unicode.IsSpace(r) || r == '\'' || r == '"'
		}), nil
	case EMAIL:
		return strings.ToLower(strings.TrimSpace(value)), nil
	case NAME:
		return strings.Join(strings.Fields(value), " "), nil
	case CARD, RRN:
		return digits(value), nil
	case PHONE:
		number := digits(value)
		if number == "" {
			return "", nil
		}
		if strings.HasPrefix(number, "0") && !strings.HasPrefix(strings.TrimSpace(value), "+") {
			number = "82" + number[1:]
		}
		return "+" + number, nil
	default:
		return "", ErrInvalidType
	}
}

func digits(value string) string {
	return strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, value)
}
