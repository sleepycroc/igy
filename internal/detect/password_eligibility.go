package detect

import (
	"regexp"
	"strings"

	"github.com/sleepycroc/igy/internal/exitcheck"
)

var (
	contextReference = regexp.MustCompile(`\$\{\{[^\r\n]*?\}\}|\$\{[A-Za-z_]\w*[^}\r\n]*\}|` + reference.String())
	contextFiller    = regexp.MustCompile(`(?i)^(?:` + exitcheck.Template + `|` + exitcheck.Filler +
		`|password|passwd|secret|sample|dummy|foo|bar|test|mypassword|yourpassword|\.{3,}|•+)$`)
	optionFiller = regexp.MustCompile(`(?i)^` + exitcheck.Filler + `(?:[.,!?;:)\]}]+$|[\s\p{Z}])`)
	proseWords   = regexp.MustCompile(`(?i)^(?:to|the|a|an|is|was|be|are|for|of|and|or|in|on|at|by|as|if|when|` +
		`it|this|that|here|there|not|no|never|none|wrong|invalid|incorrect|correct|valid|required|optional|` +
		`expired|missing|empty|blank|set|unset|changed|reset|weak|strong|short|long|too|also|still|now|same|` +
		`different|hidden|protected|encrypted|mandatory|case-sensitive|ok|fine|documentation|docs|doc|flag|` +
		`option|argument|parameter|value|field|setting|settings|help|manual|usage|below|above|following|` +
		`change|policy|manager|strength|must|should|will|can|with|recovery|case|entirely|already|` +
		`syntax|switch|sent)$`)
	sentenceEnd = regexp.MustCompile(`[.,!?;:)]$`)
	flagWord    = regexp.MustCompile(`^--?[A-Za-z][A-Za-z0-9-]*$`)
	particle    = regexp.MustCompile(`(?:입니다|이에요|예요|이고|이야|야|임|인데)$`)
	firstHangul = regexp.MustCompile(`\p{Hangul}`)
	hangul      = regexp.MustCompile(`^\p{Hangul}+$`)
	count       = regexp.MustCompile(`^[0-9]+(?:[~-][0-9]+)?`)
	countUnit   = regexp.MustCompile(`^(?:자|글자|자리|문자|개|이상|이하|미만|초과)`)
	article     = regexp.MustCompile(`(?i)^[ \t]+(?:a|an|the|this|that|your|its)\b`)
	uniformWord = regexp.MustCompile(`^(?:[a-z]{5,}|[A-Z]{5,})$`)
	predicate   = regexp.MustCompile(`(?i)(?:ed|ing|able|ible|ive|ful|less|ous)$`)
	lengthUnit  = regexp.MustCompile(`(?i)^[ \t]+(?:characters?|chars?|digits?)\b`)
)

func (site passwordSite) excluded(value string) bool {
	if site.quote == 0 && (site.syntax == optionValue || site.syntax == commandValue) {
		// Delimiters do not turn a filler into a credential. Never
		// shorten a real argument or change a quoted literal.
		if flagWord.MatchString(value) || optionFiller.MatchString(value) {
			return true
		}
	}
	return value == "" || placeholder.MatchString(value) || contextFiller.MatchString(value) ||
		contextReference.FindString(value) == value
}

// Explicit quotes delimit a literal even in chat. Otherwise only weak
// positions let surrounding language shorten or disqualify a value.
func (site passwordSite) eligiblePassword(value, after string) string {
	if site.example {
		return ""
	}
	strong := site.strong()
	word := value
	if !strong {
		word = site.syntax.weakWord(value, after)
	}
	clean := strings.TrimSpace(word)
	if site.excluded(clean) || contextFiller.MatchString(value) {
		return ""
	}
	switch site.syntax {
	case optionValue, commandValue, attachedValue, assignmentValue:
		if templateValue(clean, site.quote, false) {
			return ""
		}
	case headerValue, yamlValue, memberValue, literalValue, chatValue, koreanValue, englishValue:
	}
	if strong {
		return value
	}
	if proseWords.MatchString(word) {
		return ""
	}
	if site.syntax.descriptive(word, after) {
		return ""
	}
	return word
}

func (syntax valueContext) weakWord(value, after string) string {
	word := sentenceEnd.ReplaceAllString(value, "")
	// Check the unit before splitting the Hangul tail off a number.
	if koreanCount(word, after) {
		return ""
	}
	if syntax != koreanValue && syntax != chatValue {
		if hangul.MatchString(word) {
			return ""
		}
		return word
	}
	match := firstHangul.FindStringIndex(word)
	if match == nil {
		return word
	}
	if match[0] > 0 {
		return word[:match[0]]
	}
	// Only a standalone Hangul word is ambiguous enough to mask. Keep
	// policy instructions and the first words of longer sentences visible.
	if word == "변경" || hangul.MatchString(word) && word == value && strings.TrimSpace(after) != "" {
		return ""
	}
	return particle.ReplaceAllString(word, "")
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
