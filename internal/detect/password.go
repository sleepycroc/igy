package detect

import (
	"regexp"
	"strings"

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
	option = regexp.MustCompile(`(?i)(\x60[^\x60\r\n]*\x60|\b(?:this|that|it) is --[\w-]+ (?:documentation|usage)\.)|` +
		`(?:^|[\s"'(;|])(?:(--[\w-]*` + exitcheck.LongOption +
		`(?:=|[ \t]+))|(?:proxy-)?authorization:[ \t]*(?:bearer|basic)[ \t]+)`)
	member = regexp.MustCompile(`(?im)(?:^[ \t]*(?:-[ \t]+)?|[{,]\s*)["']?(` + fieldName + `)["']?[ \t]*:`)
	chat   = regexp.MustCompile(`(?i)(?:^|[\s("'])(?:((?:비번|비밀번호|패스워드)(?:은|는|:))|` +
		`pw(?:[ \t]+|:)|(password[ \t]+is[ \t]+))`)
	quoted   = regexp.MustCompile(`^(?:"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*')`)
	ending   = regexp.MustCompile(`(?:입니다|이야|야|으로|로)[.,!?)]?$|[.,?)]$`)
	nonValue = regexp.MustCompile(`^(?:\$\{|--|\\\r?\n)`)
	urlSlot  = regexp.MustCompile(`[a-zA-Z][\w+.-]*` + exitcheck.UserinfoSlot)
)

type valueContext int

const (
	assignmentValue valueContext = iota
	optionValue
	attachedValue
	headerValue
	yamlValue
	memberValue
	chatValue
	koreanValue
	predicateValue
)

// IsPasswordMember reports whether a JSON member prefix (quoted name
// through the colon, without the value) introduces a password.
func IsPasswordMember(prefix string) bool {
	return member.MatchString(prefix)
}

func (s *scan) passwords() {
	s.passwordOptions()
	s.passwordMembers()
	for _, m := range chat.FindAllStringSubmatchIndex(s.text, -1) {
		context := chatValue
		switch {
		case m[2] >= 0:
			context = koreanValue
		case m[4] >= 0:
			context = predicateValue
		}
		s.passwordValue(s.text[m[1]:], m[1], context)
	}
}

func (s *scan) passwordOptions() {
	for _, m := range option.FindAllStringSubmatchIndex(s.text, -1) {
		if m[2] >= 0 {
			continue
		}
		context := headerValue
		switch {
		case s.text[m[1]-1] == '=':
			context = attachedValue
		case m[4] >= 0:
			context = optionValue
		}
		s.passwordValue(s.text[m[1]:], m[1], context)
	}
}

func (s *scan) passwordMembers() {
	for _, m := range member.FindAllStringSubmatchIndex(s.text, -1) {
		// A bare "pw:" is chat; quoted and object keys are structured.
		if strings.EqualFold(s.text[m[2]:m[3]], "pw") && strings.TrimSpace(s.text[m[0]:m[2]]) == "" {
			continue
		}
		start, context := m[1], memberValue
		if m[2] > 0 && s.text[m[2]-1] == '"' {
			start = len(s.text) - len(strings.TrimLeft(s.text[start:], " \t\r\n"))
			// JSON numbers, literals and containers aren't password strings,
			// even when this document is embedded in a line of prose.
			if start == len(s.text) || s.text[start] != '"' {
				continue
			}
		} else if !strings.ContainsAny(s.text[m[0]:m[2]], "{,") {
			context = yamlValue
		}
		s.passwordValue(s.text[start:], start, context)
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
	shell := context == optionValue || context == attachedValue || context == assignmentValue
	if shell && templateValue(strings.TrimSpace(value), quote, false) {
		return
	}
	s.addPassword(value, start)
}

func (s *scan) addPassword(value string, start int) {
	clean := strings.TrimSpace(value)
	if clean == "" || placeholder.MatchString(clean) || reference.FindString(clean) == clean {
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
		s.addPassword(value, start+at-len(value))
		authorities = append(authorities, []int{start, hostStart + hostEnd})
	}
	s.exclude(authorities, func(m candidate) bool { return m.Type == Email })
}
