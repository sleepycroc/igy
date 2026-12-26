package detect

import (
	"regexp"
	"strings"

	"github.com/sleepycroc/igy/internal/exitcheck"
)

var (
	placeholder = regexp.MustCompile(`(?i)^(?:` + exitcheck.Template + `|` + exitcheck.Filler +
		`|your[_-].*|x{1,2}|<[^>]*>|change_me|example|\*+|password|passwd|secret|sample|dummy|foo|bar|test|` +
		`mypassword|yourpassword|\.{3,}|•+)$`)
	proseWords = regexp.MustCompile(`(?i)^(?:to|the|a|an|is|was|be|are|for|of|and|or|in|on|at|by|as|if|when|` +
		`it|this|that|here|there|not|no|never|none|wrong|invalid|incorrect|correct|valid|required|optional|` +
		`expired|missing|empty|blank|set|unset|changed|reset|weak|strong|short|long|too|also|still|now|same|` +
		`different|hidden|protected|encrypted|mandatory|case-sensitive|ok|fine|documentation|docs|doc|flag|` +
		`option|argument|parameter|value|field|setting|settings|help|manual|usage|below|above|following|` +
		`change|policy|manager|strength|must|should|will|can|with|recovery|case|entirely|already|` +
		`syntax|switch|sent)$`)
	sentenceEnd = regexp.MustCompile(`[.,!?;:)]$`)
	particle    = regexp.MustCompile(`(?:입니다|이야|야|으로|로)$`)
	hangul      = regexp.MustCompile(`^\p{Hangul}+$`)
	count       = regexp.MustCompile(`^[0-9]+(?:[~-][0-9]+)?`)
	countUnit   = regexp.MustCompile(`^(?:자|글자|자리|문자|개|이상|이하|미만|초과)`)
	article     = regexp.MustCompile(`(?i)^[ \t]+(?:a|an|the|this|that|your|its)\b`)
	uniformWord = regexp.MustCompile(`^(?:[a-z]{5,}|[A-Z]{5,})$`)
	predicate   = regexp.MustCompile(`(?i)(?:ed|ing|able|ible|ive|ful|less|ous)$`)
	lengthUnit  = regexp.MustCompile(`(?i)^[ \t]+(?:characters?|chars?|digits?)\b`)
)

func (site passwordSite) excluded(value string) bool {
	if strings.HasPrefix(value, "-") && (site.syntax != assignmentValue || site.quote == 0) {
		return true
	}
	return value == "" || placeholder.MatchString(value) || reference.FindString(value) == value
}

// Explicit quotes delimit a literal even in chat. Otherwise only weak
// positions let surrounding language shorten or disqualify a value.
func (site passwordSite) eligiblePassword(value, after string) string {
	clean := strings.TrimSpace(value)
	if site.excluded(clean) || site.example {
		return ""
	}
	switch site.syntax {
	case optionValue, commandValue, attachedValue, assignmentValue:
		if templateValue(clean, site.quote, false) {
			return ""
		}
	case headerValue, yamlValue, memberValue, literalValue, chatValue, koreanValue, englishValue:
	}
	if site.strong() {
		return value
	}
	word := sentenceEnd.ReplaceAllString(value, "")
	if site.syntax == koreanValue {
		word = particle.ReplaceAllString(word, "")
	}
	if word != value && site.excluded(word) {
		return ""
	}
	if proseWords.MatchString(word) || hangul.MatchString(word) || koreanCount(word, after) {
		return ""
	}
	if site.syntax.descriptive(word, after) {
		return ""
	}
	return word
}

func (site passwordSite) strong() bool {
	if site.quote != 0 {
		return true
	}
	switch site.syntax {
	case assignmentValue, commandValue, attachedValue, headerValue, yamlValue, memberValue, literalValue:
		return true
	case chatValue, koreanValue, englishValue, optionValue:
		return false
	}
	return false
}

func (syntax valueContext) descriptive(word, after string) bool {
	if syntax != optionValue && syntax != englishValue {
		return false
	}
	if uniformWord.MatchString(word) && predicate.MatchString(word) {
		return true
	}
	if syntax == optionValue {
		return article.MatchString(after)
	}
	return count.FindString(word) == word && lengthUnit.MatchString(after)
}

func koreanCount(word, after string) bool {
	number := count.FindString(word)
	if number == "" {
		return false
	}
	unit := word[len(number):]
	if unit == "" {
		unit = strings.TrimLeft(after, " \t")
	}
	return countUnit.MatchString(unit)
}
