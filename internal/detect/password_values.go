package detect

import (
	"regexp"
	"strings"
)

var (
	comment = regexp.MustCompile(`(?:^|[ \t])#`)
	prose   = regexp.MustCompile(`^(?:is|was|wrong|incorrect|invalid|required|expired|reset|change|changed|` +
		`policy|manager|field|protected|strength|too|must|should|will|can|the|a|an|to|for|of|and|or|` +
		`flag|option|value|if|when|documentation|with|help|recovery|not|no|never|also|still|now|missing)$`)
	predicate   = regexp.MustCompile(`^(?:case-sensitive[.]?$|[a-z]+[ \t]+[a-z]+\b)`)
	koreanProse = regexp.MustCompile(`^(?:\p{Hangul}+|[0-9]+(?:[~-][0-9]+)?(?:자|글자|자리|문자))$`)
)

func unquotedPassword(raw string, context valueContext) string {
	if raw == "" || nonValue.MatchString(raw) {
		return ""
	}
	switch context {
	case assignmentValue, yamlValue:
		value := beforeDelimiter(raw, "\r\n")
		if m := comment.FindStringIndex(value); m != nil {
			value = value[:m[0]]
		}
		value = strings.TrimRight(value, " \t")
		if context == yamlValue {
			return scalarPassword(value)
		}
		return value
	case memberValue:
		return scalarPassword(strings.TrimRight(beforeDelimiter(raw, ",}];\r\n"), " \t"))
	case headerValue:
		return beforeDelimiter(raw, " \t\r\n,;\"'")
	case optionValue, attachedValue:
		value := optionPassword(raw)
		if context == optionValue && prose.MatchString(value) {
			return ""
		}
		return value
	case chatValue, koreanValue, predicateValue:
		return chatPassword(raw, context)
	}
	return ""
}

// Korean chat depends only on the first word. In "password is ..." two
// lowercase English words are a description, not a credential and a verb.
func chatPassword(raw string, context valueContext) string {
	word := beforeDelimiter(raw, " \t\r\n,}];\"'`")
	value := ending.ReplaceAllString(word, "")
	if placeholder.MatchString(word) || koreanProse.MatchString(value) {
		return ""
	}
	if context != koreanValue && prose.MatchString(value) {
		return ""
	}
	if context == predicateValue && predicate.MatchString(raw) {
		return ""
	}
	return value
}

func beforeDelimiter(raw, delimiters string) string {
	if end := strings.IndexAny(raw, delimiters); end >= 0 {
		return raw[:end]
	}
	return raw
}

func scalarPassword(value string) string {
	switch value {
	case "", "null", "true", "false":
		return ""
	}
	if strings.ContainsAny(value[:1], "|>[{#") || strings.ContainsAny(value, " \t") {
		return ""
	}
	return value
}

func optionPassword(raw string) string {
	if raw[0] == '-' || raw[0] == '#' {
		return ""
	}
	value := beforeDelimiter(raw, " \t\r\n;|&\"'`")
	depth := 0
scan:
	for i, r := range value {
		switch r {
		case '(':
			depth++
		case ')':
			if depth == 0 {
				value = value[:i]
				break scan
			}
			depth--
		}
	}
	return value
}
