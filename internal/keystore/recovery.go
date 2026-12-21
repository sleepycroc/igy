package keystore

import (
	"encoding/base32"
	"errors"
	"strings"
	"unicode"
)

var recoveryEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// FormatRecovery returns thirteen groups of four characters for one-time display.
func FormatRecovery(key WrappingKey) string {
	text := recoveryEncoding.EncodeToString(key[:])
	groups := make([]string, len(text)/4)
	for i := range groups {
		groups[i] = text[i*4 : (i+1)*4]
	}
	return strings.Join(groups, "-")
}

// ErrInvalidRecovery reports malformed text without echoing the secret.
var ErrInvalidRecovery = errors.New("invalid recovery key")

// ParseRecovery accepts mixed case, whitespace and optional dashes.
func ParseRecovery(text string) (WrappingKey, error) {
	compact := strings.Map(func(r rune) rune {
		switch {
		case r == '-' || unicode.IsSpace(r):
			return -1
		case r >= 'a' && r <= 'z':
			return unicode.ToUpper(r)
		default:
			return r
		}
	}, text)
	if len(compact) != recoveryEncoding.EncodedLen(len(WrappingKey{})) {
		return WrappingKey{}, ErrInvalidRecovery
	}
	raw, err := recoveryEncoding.DecodeString(compact)
	// Reject nonzero unused bits in the last symbol.
	if err != nil || recoveryEncoding.EncodeToString(raw) != compact {
		return WrappingKey{}, ErrInvalidRecovery
	}
	return WrappingKey(raw), nil
}
