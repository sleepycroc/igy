package detect

import (
	"regexp"
	"strings"

	"github.com/sleepycroc/igy/internal/exitcheck"
)

var (
	passwordName   = regexp.MustCompile(`(?i)^` + fieldName + `(?:_\w+)?$`)
	passwordSuffix = regexp.MustCompile(`(?i)` + exitcheck.PasswordPart + `$`)
	binding        = regexp.MustCompile(`(?:^|[ \t\x60])(?:#|(?:--env=|-e=?)?(["']?)([A-Za-z_]\w*)[ \t]*=)`)
	// Serialized log strings escape the surrounding quotes once. Do not
	// consume the escaped newline, next binding or enclosing JSON syntax.
	logLiteral = regexp.MustCompile(`^\\"(?:\\\\\\.|\\\\|\\[^"\\]|[^"\\\r\n])*\\"`)
)

func passwordVariable(name string) bool {
	return (passwordName.MatchString(name) || passwordSuffix.MatchString(name)) &&
		!strings.HasSuffix(strings.ToUpper(name), "_FILE")
}

// A line-leading dotenv value can contain spaces and punctuation. In an
// argument list the binding ends at the shell word, not at the end of the
// command. Quoting can surround the value or the entire NAME=value pair.
func (s *scan) passwordAssignments(line string, offset int) {
	quotedEnd := 0
	for _, m := range binding.FindAllStringSubmatchIndex(line, -1) {
		if m[0] < quotedEnd {
			continue
		}
		if m[4] < 0 {
			break // comment
		}
		// Ignore apparent comments and bindings inside an earlier quoted
		// argument, including non-password bindings such as MODE="a # b".
		quoteAt := m[1]
		if m[2] < m[3] {
			quoteAt = m[2]
		}
		literal := quoted.FindString(line[quoteAt:])
		quotedEnd = quoteAt + len(literal)
		name := line[m[4]:m[5]]
		if !passwordVariable(name) {
			continue
		}
		start := m[1]
		raw := line[start:]
		site := passwordSite{syntax: assignmentValue}
		switch {
		case quoteAt < start:
			if literal == "" {
				continue
			}
			site.quote = literal[0]
			raw = line[start : quotedEnd-1]
		case strings.HasPrefix(raw, `\"`):
			logValue := logLiteral.FindString(raw)
			if logValue == "" {
				continue
			}
			site.quote = '"'
			quotedEnd = start + len(logValue)
			start += 2
			raw = line[start : quotedEnd-2]
		case literal == "":
			raw = assignmentText(line, m)
		}
		s.passwordValue(raw, offset+start, site)
	}
}

func assignmentText(line string, m []int) string {
	raw := line[m[1]:]
	prefix := strings.TrimSpace(line[:m[4]])
	// Preserve whole-line dotenv values for standalone fields.
	// Compact names such as PGPASSWORD also prefix commands without flags.
	dotenv := prefix == "export" || prefix == "" && passwordName.MatchString(line[m[4]:m[5]])
	if dotenv && !commandFollows(raw) {
		return raw
	}
	// Shell bindings have no space around '='. A comparison is not a binding.
	if m[5] != m[1]-1 || strings.HasPrefix(raw, "=") {
		return ""
	}
	return beforeDelimiter(raw, " \t`")
}

func commandFollows(raw string) bool {
	end := strings.IndexAny(raw, " \t")
	if end < 0 {
		return false
	}
	tail := strings.TrimLeft(raw[end:], " \t")
	if before, _, found := strings.Cut(tail, "#"); found {
		tail = before
	}
	return strings.HasPrefix(tail, "/") || strings.HasPrefix(tail, "./") ||
		optionToken.MatchString(tail) || assignment.MatchString(tail)
}
