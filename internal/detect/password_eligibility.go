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
		`change|policy|manager|strength|must|should|will|can|with|recovery|case|entirely|already)$`)
	sentenceEnd = regexp.MustCompile(`[.,!?;:)]$`)
	particle    = regexp.MustCompile(`(?:입니다|이야|야|으로|로)$`)
	hangul      = regexp.MustCompile(`^\p{Hangul}+$`)
	count       = regexp.MustCompile(`^[0-9]+(?:[~-][0-9]+)?`)
	countUnit   = regexp.MustCompile(`^(?:자|글자|자리|문자|개|이상|이하|미만|초과)`)
	docPrefix   = regexp.MustCompile(`(?i)^(?:the|a|an|this|that|your|our|its|see|use|with|via)$`)
	lowerWord   = regexp.MustCompile(`^[a-z]+$`)
	nextLower   = regexp.MustCompile(`^[ \t]+[a-z]+\b`)
	commandTail = regexp.MustCompile(`^(?:--?\w|[|;><)]|&&)`)
)

func excludedPassword(value string) bool {
	return value == "" || strings.HasPrefix(value, "-") ||
		placeholder.MatchString(value) || reference.FindString(value) == value
}

// Explicit quotes delimit a literal even in chat. Otherwise only weak
// positions let surrounding language shorten or disqualify a value.
func (site passwordSite) eligiblePassword(value, after string) string {
	clean := strings.TrimSpace(value)
	if excludedPassword(clean) {
		return ""
	}
	shell := site.syntax == optionValue || site.syntax == attachedValue || site.syntax == assignmentValue
	if shell && templateValue(clean, site.quote, false) {
		return ""
	}
	if site.strong(value, after) {
		return value
	}
	word := sentenceEnd.ReplaceAllString(value, "")
	if site.syntax == koreanValue {
		word = particle.ReplaceAllString(word, "")
	}
	if word != value && excludedPassword(word) {
		return ""
	}
	if proseWords.MatchString(word) || hangul.MatchString(word) || koreanCount(word, after) {
		return ""
	}
	if site.syntax == optionValue && site.documentedOption(word, after) {
		return ""
	}
	return word
}

func (site passwordSite) strong(value, after string) bool {
	if site.quote != 0 {
		return true
	}
	switch site.syntax {
	case assignmentValue, attachedValue, headerValue, yamlValue, memberValue, urlValue:
		return true
	case chatValue, koreanValue:
		return false
	case optionValue:
		tail := strings.TrimLeft(after, " \t")
		if tail == "" || tail[0] == '\n' || tail[0] == '\r' {
			return !sentenceEnd.MatchString(value)
		}
		if strings.ContainsAny(tail[:1], "\"'`") {
			before := site.beforeOption
			line := before[strings.LastIndexByte(before, '\n')+1:]
			return strings.Count(line, tail[:1])%2 == 1
		}
		return commandTail.MatchString(tail)
	}
	return false
}

func (site passwordSite) documentedOption(word, after string) bool {
	before := strings.TrimRight(site.beforeOption, " \t")
	prev := before[strings.LastIndexAny(before, " \t\r\n")+1:]
	return docPrefix.MatchString(prev) || lowerWord.MatchString(word) && nextLower.MatchString(after)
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
