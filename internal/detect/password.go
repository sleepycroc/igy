package detect

import (
	"regexp"
	"strings"
	"unicode"

	"github.com/sleepycroc/igy/internal/exitcheck"
)

const fieldName = `(?:\w+_)?` + exitcheck.PasswordPart

var (
	passwordName = regexp.MustCompile(`(?i)^` + fieldName + `(?:_\w+)?$`)
	placeholder  = regexp.MustCompile(`(?i)^(?:` + exitcheck.Template + `|` + exitcheck.Filler +
		`|your[_-].*|x+|<[^>]*>|change_me|example|\*+|password|passwd|secret|sample|dummy|foo|bar|test|` +
		`mypassword|yourpassword|\.{3,}|•+)$`)
	// Keep marker boundaries separate from values. Only object members and
	// YAML lines qualify as fields; a colon in ordinary prose is not enough.
	option = regexp.MustCompile(`(?i)(?:^|[\s"'(;|])(?:--[\w-]*` + exitcheck.LongOption +
		`(?:=|[ \t]+)|(?:proxy-)?authorization:[ \t]*(?:bearer|basic)[ \t]+)`)
	member = regexp.MustCompile(`(?im)(?:^[ \t]*(?:-[ \t]+)?|[{,]\s*)["']?(` + fieldName + `)["']?[ \t]*:`)
	chat   = regexp.MustCompile(`(?i)(?:^|[\s("'])(?:(?:비번|비밀번호|패스워드)(?:은|는|:)|` +
		`pw(?:[ \t]+|:)|password[ \t]+is[ \t]+)`)
	quoted   = regexp.MustCompile(`^(?:"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*')`)
	ending   = regexp.MustCompile(`(?:입니다|이야|야|으로|로)?[.,!?)]?$`)
	nonValue = regexp.MustCompile(`^(?:\$\{|--|\\\r?\n)`)
	urlSlot  = regexp.MustCompile(`[a-zA-Z][\w+.-]*` + exitcheck.UserinfoSlot)
)

type valueContext int

const (
	assignmentValue valueContext = iota
	optionValue
	memberValue
	chatValue
)

func (s *scan) passwords() {
	for _, m := range option.FindAllStringIndex(s.text, -1) {
		s.passwordValue(s.text[m[1]:], m[1], optionValue)
	}
	for _, m := range member.FindAllStringSubmatchIndex(s.text, -1) {
		// A bare "pw:" is chat; quoted and object keys are structured.
		if strings.EqualFold(s.text[m[2]:m[3]], "pw") && strings.TrimSpace(s.text[m[0]:m[2]]) == "" {
			continue
		}
		start := m[1]
		if m[2] > 0 && s.text[m[2]-1] == '"' {
			start = len(s.text) - len(strings.TrimLeft(s.text[start:], " \t\r\n"))
			// JSON numbers, literals and containers aren't password strings,
			// even when this document is embedded in a line of prose.
			if start == len(s.text) || s.text[start] != '"' {
				continue
			}
		}
		s.passwordValue(s.text[start:], start, memberValue)
	}
	for _, m := range chat.FindAllStringIndex(s.text, -1) {
		s.passwordValue(s.text[m[1]:], m[1], chatValue)
	}
}

func (s *scan) passwordValue(raw string, offset int, context valueContext) {
	value := strings.TrimLeft(raw, " \t")
	start := offset + len(raw) - len(value)
	var quote byte
	if strings.HasPrefix(value, `"`) || strings.HasPrefix(value, `'`) {
		literal := quoted.FindString(value)
		if literal == "" {
			return
		}
		quote, value = literal[0], literal[1:len(literal)-1]
		start++
	} else {
		value = unquotedPassword(value, context)
	}
	if context == chatValue && !passwordShape(value) {
		return
	}
	s.addPassword(value, start, quote)
}

func unquotedPassword(raw string, context valueContext) string {
	if nonValue.MatchString(raw) {
		return ""
	}
	delimiters := " \t\r\n,}];\"'`"
	switch context {
	case assignmentValue, memberValue:
		delimiters += "#"
	case optionValue:
		if raw != "" && strings.ContainsAny(raw[:1], "-#") {
			return ""
		}
		delimiters += "&|"
	case chatValue:
	}
	end := strings.IndexAny(raw, delimiters)
	if end < 0 {
		end = len(raw)
	}
	value := raw[:end]
	if context == memberValue && !singleScalar(value, raw[end:]) {
		return ""
	}
	if context == chatValue {
		return ending.ReplaceAllString(value, "")
	}
	return value
}

func singleScalar(value, rest string) bool {
	switch value {
	case "", "null", "true", "false":
		return false
	}
	if strings.ContainsAny(value[:1], "|>[{") {
		return false
	}
	tail := strings.TrimLeft(rest, " \t")
	return tail == "" || strings.ContainsAny(tail[:1], "\r\n#,}];")
}

func passwordShape(value string) bool {
	var lower, upper, other bool
	n := 0
	for _, r := range value {
		n++
		lower = lower || unicode.IsLower(r)
		upper = upper || unicode.IsUpper(r)
		other = other || unicode.IsDigit(r) || unicode.IsSymbol(r) || unicode.IsPunct(r)
	}
	return n >= 4 && (other || lower && upper)
}

func (s *scan) addPassword(value string, start int, quote byte) {
	clean := strings.TrimSpace(value)
	if clean == "" || placeholder.MatchString(clean) || templateValue(clean, quote, true) ||
		strings.HasPrefix(clean, "%") && reference.FindString(clean) == clean {
		return
	}
	s.add(Password, span{start, start + len(value)}, generic)
}

// A password followed by @ and a dotted host looks like an email. Exclude
// that synthetic address before merging candidates, never registered values.
func (s *scan) urlPasswords() {
	slots := urlSlot.FindAllStringIndex(s.text, -1)
	authorities := slots[:0]
	for _, m := range slots {
		_, authority, _ := strings.Cut(s.text[m[0]:m[1]], "://")
		start := m[1] - len(authority)
		if end := strings.IndexAny(authority, "/?#"); end >= 0 {
			authority = authority[:end]
		}
		at := strings.LastIndexByte(authority, '@')
		if at < 0 {
			continue
		}
		_, value, ok := strings.Cut(authority[:at], ":")
		hostStart := start + at + 1
		hostEnd := strings.IndexAny(s.text[hostStart:], "/?#: \t\r\n\"'")
		if hostEnd < 0 {
			hostEnd = len(s.text) - hostStart
		}
		if !ok || hostEnd == 0 {
			continue
		}
		s.addPassword(value, start+at-len(value), 0)
		authorities = append(authorities, []int{start, hostStart + hostEnd})
	}
	s.exclude(authorities, func(m candidate) bool { return m.Type == Email })
}
