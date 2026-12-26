package detect

import (
	"regexp"
	"strings"
)

var (
	quoted   = regexp.MustCompile(`^(?:"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|\x60[^\x60\r\n]*\x60)`)
	nonValue = regexp.MustCompile(`^(?:\$\{|\\\r?\n)`)
)

type valueContext int

const (
	assignmentValue valueContext = iota
	optionValue
	commandValue
	attachedValue
	headerValue
	yamlValue
	memberValue
	chatValue
	englishValue
	koreanValue
	literalValue
)

func (s *scan) passwords() {
	s.passwordMembers()
	s.passwordArguments()
	s.passwordElements()
	if strings.Contains(s.text, "?") {
		s.queryPasswords()
	}
	offset := 0
	for line := range strings.SplitSeq(s.text, "\n") {
		// Keep the line break so a shell continuation is not a literal password.
		s.passwordLine(s.text[offset:min(offset+len(line)+1, len(s.text))], offset)
		offset += len(line) + 1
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
	case site.syntax != literalValue && value != "" && strings.ContainsAny(value[:1], "\"'`"):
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
