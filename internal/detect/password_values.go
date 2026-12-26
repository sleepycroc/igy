package detect

import (
	"regexp"
	"strings"
)

var (
	comment   = regexp.MustCompile(`(?:^|[ \t])#`)
	yamlBlock = regexp.MustCompile(`^[ \t]*[|>][-+]?[ \t]*(?:#[^\r\n]*)?\r?\n[ \t]+`)
	policy    = regexp.MustCompile(`(?i)^(?:must|should|needs? to|has to)[ \t]+`)
)

func unquotedPassword(raw string, context valueContext) string {
	if raw == "" || nonValue.MatchString(raw) {
		return ""
	}
	switch context {
	case assignmentValue:
		// The binding parser already removed any dotenv comment. A '#'
		// immediately after a shell assignment's '=' belongs to the word.
		return strings.TrimRight(raw, " \t")
	case yamlValue:
		value := beforeDelimiter(raw, "\r\n")
		if m := comment.FindStringIndex(value); m != nil {
			value = value[:m[0]]
		}
		value = strings.TrimRight(value, " \t")
		if policy.MatchString(value) {
			return ""
		}
		return scalarPassword(value)
	case memberValue:
		return scalarPassword(strings.TrimRight(beforeDelimiter(raw, ",}];\r\n"), " \t"))
	case headerValue:
		return beforeDelimiter(raw, " \t\r\n,;\"'`")
	case optionValue, commandValue:
		if raw[0] == '#' {
			return ""
		}
		return optionPassword(raw)
	case attachedValue:
		return optionPassword(raw)
	case chatValue, koreanValue, englishValue:
		return beforeDelimiter(raw, " \t\r\n,}];\"'`")
	case literalValue:
		return raw
	}
	return ""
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
	if strings.ContainsAny(value[:1], "|>[{#") {
		return ""
	}
	return value
}

func optionPassword(raw string) string {
	value := beforeDelimiter(raw, " \t\r\n;|&<>\"'`")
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
