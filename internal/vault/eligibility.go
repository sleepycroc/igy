package vault

import (
	"errors"
	"regexp"
	"strings"
	"unicode"

	"github.com/sleepycroc/igy/internal/token"
)

// ErrUnsafeAlias deliberately omits the attempted value.
var ErrUnsafeAlias = errors.New("[igy] invalid additional spelling: use at least four letters or digits, " +
	"not digits alone, JSON syntax, literals or escape fragments")

// A quoted member boundary in the middle is also syntax, e.g. a","b.
var syntaxFragment = regexp.MustCompile(`(?i)\\u|u00[[:xdigit:]]{2}|"\s*[,:{}\[\]]|[,:{}\[\]]\s*"`)

// eligibleSpelling is shared by explicit registration and the read-only
// matcher. Old vaults retain their aliases for lookup, deletion and #49.
func eligibleSpelling(value string) bool {
	const edges = `"'\,:[]{}`
	text := strings.TrimSpace(value)
	if text == "" || strings.ContainsAny(text[:1], edges) || strings.ContainsAny(text[len(text)-1:], edges) ||
		syntaxFragment.MatchString(text) {
		return false
	}
	letters, digits := 0, 0
	for _, r := range text {
		switch {
		case unicode.IsLetter(r):
			letters++
		case unicode.IsDigit(r):
			digits++
		}
	}
	if letters+digits < 4 || !strings.ContainsFunc(text, func(r rune) bool { return !unicode.IsDigit(r) }) {
		return false
	}
	word := strings.TrimFunc(text, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	switch word {
	case "true", "false", "null":
		return false
	default:
		return true
	}
}

// SpellingSkeleton folds case and removes everything except letters and
// decimal digits. It is only a possibility test, never proof of ownership.
func SpellingSkeleton(text string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, text)
}

// Skeletons is the slow path when decoding exhausted its byte allowance.
// The vault stores only keyed alias digests. Derive the common skeleton
// from each candidate's original: case, whitespace, quoting and numeric
// separators do not change it. PHONE also allows a domestic 0 for +82.
func (index *SpellingIndex) Skeletons() ([]string, error) {
	seen := make(map[string]bool)
	var forms []string
	for _, owner := range index.accepted.candidates {
		if seen[owner] {
			continue
		}
		seen[owner] = true
		r, err := index.v.Resolve(index.ctx, owner)
		if err != nil {
			return nil, err
		}
		t, err := token.Parse(owner)
		if err != nil {
			return nil, err
		}
		form, ok := strictForm(t.Type(), r.Value)
		if !ok {
			form = r.Value
		}
		if t.Type() == token.KEY && !eligibleSpelling(form) {
			continue
		}
		s := SpellingSkeleton(form)
		if len([]rune(s)) >= 4 {
			forms = append(forms, s)
			if t.Type() == token.PHONE && strings.HasPrefix(s, "82") {
				forms = append(forms, "0"+s[2:])
			}
		}
	}
	return forms, nil
}
