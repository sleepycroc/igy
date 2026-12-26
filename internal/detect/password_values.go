package detect

import (
	"regexp"
	"strings"
)

var (
	comment = regexp.MustCompile(`(?:^|[ \t])#`)
	prose   = regexp.MustCompile(`(?i)^(?:is|was|wrong|incorrect|invalid|required|expired|reset|change|changed|` +
		`policy|manager|field|protected|strength|too|must|should|will|can|the|a|an|to|for|of|and|or|` +
		`flag|option|value|if|when|documentation)[.,!?:;]?$`)
	koreanProse = regexp.MustCompile(`^[0-9]*\p{Hangul}+$`)
	koreanUnit  = regexp.MustCompile(`^[0-9]+[ \t]+(?:자|글자|자리|문자)`)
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
	case optionValue:
		return optionPassword(raw)
	case chatValue:
		return chatPassword(raw)
	}
	return ""
}

// Quoting opts into a literal. In unquoted chat, skip Hangul words,
// character counts and policy descriptions, but keep an explicit particle
// or an instruction to use the preceding value.
func chatPassword(raw string) string {
	word := beforeDelimiter(raw, " \t\r\n,}];\"'`")
	value := ending.ReplaceAllString(word, "")
	if placeholder.MatchString(word) || prose.MatchString(value) || koreanProse.MatchString(value) ||
		koreanUnit.MatchString(raw) {
		return ""
	}
	next := beforeDelimiter(strings.TrimLeft(raw[len(word):], " \t"), " \t\r\n.,!?")
	if value == word && koreanProse.MatchString(next) {
		switch next {
		case "로그인해", "로그인하세요", "써봐", "써", "쓰세요", "사용해", "사용하세요", "입력해", "입력하세요", "입니다", "이야", "야":
		default:
			return ""
		}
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
	if prose.MatchString(value) {
		return ""
	}
	return value
}
