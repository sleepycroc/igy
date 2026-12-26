package detect

import (
	"regexp"
	"strings"

	"github.com/sleepycroc/igy/internal/exitcheck"
)

const fieldName = `(?:\w+_)?` + exitcheck.PasswordPart

var (
	member   = regexp.MustCompile(`(?im)(?:^[ \t]*(?:-[ \t]+)?|[{,]\s*)["']?(` + fieldName + `)["']?[ \t]*:`)
	quoted   = regexp.MustCompile(`^(?:"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*')`)
	nonValue = regexp.MustCompile(`^(?:\$\{|\\\r?\n)`)
	urlSlot  = regexp.MustCompile(`[a-zA-Z][\w+.-]*` + exitcheck.UserinfoSlot)
)

type valueContext int

const (
	assignmentValue valueContext = iota
	optionValue
	commandValue
	headerValue
	yamlValue
	memberValue
	chatValue
	englishValue
	koreanValue
	urlValue
)

// IsPasswordMember reports whether a JSON member prefix (quoted name
// through the colon, without the value) introduces a password.
func IsPasswordMember(prefix string) bool {
	return member.MatchString(prefix)
}

func (s *scan) passwords() {
	s.passwordMembers()
	offset := 0
	for line := range strings.SplitSeq(s.text, "\n") {
		// Keep the line break so a shell continuation is not a literal password.
		s.passwordLine(s.text[offset:min(offset+len(line)+1, len(s.text))], offset)
		offset += len(line) + 1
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
		s.passwordValue(s.text[start:], start, passwordSite{syntax: context})
	}
}

type passwordSite struct {
	syntax  valueContext
	quote   byte
	example bool
}

func (s *scan) passwordValue(raw string, offset int, site passwordSite) {
	value := strings.TrimLeft(raw, " \t")
	start := offset + len(raw) - len(value)
	switch {
	case site.quote != 0:
		// The assignment scanner already isolated the quoted content.
		value, start = raw, offset
	case site.syntax != urlValue && (strings.HasPrefix(value, `"`) || strings.HasPrefix(value, `'`)):
		literal := quoted.FindString(value)
		if literal == "" {
			return
		}
		site.quote, value = literal[0], literal[1:len(literal)-1]
		start++
	default:
		value = unquotedPassword(value, site.syntax)
	}
	if eligible := site.eligiblePassword(value, raw[start-offset+len(value):]); eligible != "" {
		s.add(Password, span{start, start + len(eligible)}, generic)
	}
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
		s.passwordValue(value, start+at-len(value), passwordSite{syntax: urlValue})
		authorities = append(authorities, []int{start, hostStart + hostEnd})
	}
	s.exclude(authorities, func(m candidate) bool { return m.Type == Email })
}
