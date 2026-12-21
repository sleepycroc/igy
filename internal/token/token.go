package token

import (
	"crypto/rand"
	"fmt"
	"io"
	"strings"
)

// ParseError distinguishes invalid syntax from a copying error in a legal spelling.
type ParseError string

// Parse errors never include potentially sensitive input.
const (
	ErrMalformed ParseError = "token: malformed"
	ErrBadCheck  ParseError = "token: bad check character"
)

func (e ParseError) Error() string { return string(e) }

const (
	// MaxLabelLen is the maximum number of ASCII label characters, excluding the separator.
	MaxLabelLen = 32
	idLen       = 4
	idChars     = "0123456789abcdefghijklmnopqrstuvwxyz"
	labelChars  = idChars + "_"
	// Fixed wire permutation preserves the published examples. Digits keep
	// their values because they can cross the ID/check boundary in a swap.
	checkChars = "0123456789XBCDETGHIJKLMNOPARSFUZWQYV_"
)

// Token is a comparable, validated vault handle. Construct it with Generate or Parse.
type Token struct {
	kind  Type
	label string
	id    string
}

// Type returns the value category.
func (t Token) Type() Type { return t.kind }

// Label returns the original wire label, empty for unlabelled tokens.
func (t Token) Label() string { return t.label }

// Generate draws a uniform four-character ID from source (nil uses crypto/rand).
// The vault must retry on collision. Labels may contain only [a-z0-9_].
func Generate(kind Type, label string, source io.Reader) (Token, error) {
	if _, err := ParseType(string(kind)); err != nil {
		return Token{}, fmt.Errorf("generate: %w", err)
	}
	if !validLabel(label) {
		return Token{}, ErrMalformed
	}
	if source == nil {
		source = rand.Reader
	}
	var id [idLen]byte
	for i := 0; i < len(id); {
		if _, err := io.ReadFull(source, id[i:i+1]); err != nil {
			return Token{}, fmt.Errorf("read token randomness: %w", err)
		}
		// Reject the incomplete final group rather than biasing low digits.
		if int(id[i]) < 256/len(idChars)*len(idChars) {
			id[i] = idChars[int(id[i])%len(idChars)]
			i++
		}
	}
	return Token{kind: kind, label: label, id: string(id[:])}, nil
}

func validLabel(label string) bool {
	if len(label) > MaxLabelLen {
		return false
	}
	for i := range len(label) {
		if strings.IndexByte(labelChars, label[i]) < 0 {
			return false
		}
	}
	return true
}

// Format returns the canonical wire spelling, or "" for the zero Token.
func Format(t Token) string {
	if t.kind == "" {
		return ""
	}
	body := string(t.kind) + ":"
	if t.label != "" {
		body += t.label + "_"
	}
	body += t.id
	return "⟦" + body + string(check(body)) + "⟧"
}

// The weighted sum including the check (weight 1) is zero mod 37.
// A substitution changes it by 5^k*(a-b), a swap by 4*5^k*(a-b).
// Both are nonzero mod 37 for distinct symbols legal in those positions.
// Moving a bracket, colon or required separator violates the grammar.
func check(body string) byte {
	const modulus = len(checkChars)
	sum := 0
	for _, r := range strings.ToLower(body) {
		// The colon occupies a fixed position after the type; encode it as -1.
		value := strings.IndexRune(labelChars, r)
		sum = (5*sum + value + modulus) % modulus
	}
	return checkChars[(modulus-5*sum%modulus)%modulus]
}

// Parse accepts exactly one complete handle. On either error it returns no usable token.
func Parse(raw string) (Token, error) {
	inner, opened := strings.CutPrefix(raw, "⟦")
	inner, closed := strings.CutSuffix(inner, "⟧")
	name, tail, found := strings.Cut(inner, ":")
	kind, err := ParseType(name)
	if !opened || !closed || !found || err != nil || len(tail) < idLen+1 {
		return Token{}, ErrMalformed
	}
	prefix, suffix := tail[:len(tail)-idLen-1], tail[len(tail)-idLen-1:]
	label, separated := strings.CutSuffix(prefix, "_")
	if prefix != "" && (!separated || label == "" || !validLabel(label)) {
		return Token{}, ErrMalformed
	}
	for i := range idLen {
		if strings.IndexByte(idChars, suffix[i]) < 0 {
			return Token{}, ErrMalformed
		}
	}
	if strings.IndexByte(checkChars, suffix[idLen]) < 0 {
		return Token{}, ErrMalformed
	}
	if check(inner[:len(inner)-1]) != suffix[idLen] {
		return Token{}, ErrBadCheck
	}
	return Token{kind: kind, label: label, id: suffix[:idLen]}, nil
}
