package vault

import (
	"errors"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ErrUnsafeAlias never echoes the proposed spelling.
var ErrUnsafeAlias = errors.New("[igy] invalid additional spelling: use a run of at least four letters or digits, " +
	"not digits alone, JSON syntax, literals or escape fragments")

var (
	syntaxFragment = regexp.MustCompile(`(?i)\\u|u00[[:xdigit:]]{2}|"\s*[,:{}\[\]]|[,:{}\[\]]\s*"`)
	escapeRun      = regexp.MustCompile(`(?i)^(?:[ux][[:xdigit:]]{3,4}|0{2,}[0-7][[:xdigit:]]|x0*[0-7]?[[:xdigit:]])$`)
)

// Named HTML references for ASCII characters. Check substrings within
// individual names, not over the boundary between two references.
const asciiEntities = "Tab NewLine excl quot num dollar percnt amp apos lpar rpar ast midast plus comma " +
	"period sol colon semi lt equals gt quest commat lsqb lbrack bsol rsqb rbrack Hat lowbar UnderBar " +
	"grave DiacriticalGrave lcub lbrace verbar vert VerticalLine rcub rbrace fjlig"

func literalRun(s string) bool {
	if utf8.RuneCountInString(s) < 4 || escapeRun.MatchString(s) {
		return false
	}
	return !strings.Contains(strings.ToLower(asciiEntities), strings.ToLower(s))
}

func eligibleSpelling(value string) bool {
	const edges = `"'\,:[]{}`
	text := strings.TrimSpace(value)
	if text == "" || strings.ContainsAny(text[:1], edges) || strings.ContainsAny(text[len(text)-1:], edges) ||
		syntaxFragment.MatchString(text) ||
		!strings.ContainsFunc(text, func(r rune) bool { return !unicode.IsDigit(r) }) {
		return false
	}
	separator := func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }
	switch strings.TrimFunc(text, separator) {
	case "true", "false", "null":
		return false
	}
	for run := range strings.FieldsFuncSeq(text, separator) {
		if literalRun(run) {
			return true
		}
	}
	return false
}
