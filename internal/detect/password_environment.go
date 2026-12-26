package detect

import (
	"regexp"
	"strings"

	"github.com/sleepycroc/igy/internal/exitcheck"
)

var (
	passwordName   = regexp.MustCompile(`(?i)^` + fieldName + `(?:_\w+)?$`)
	passwordSuffix = regexp.MustCompile(`(?i)` + exitcheck.PasswordPart + `$`)
	binding        = regexp.MustCompile(`(?:^|[ \t\x60;|&]|\\[nrt]|:[ \t]*")` +
		`(?:#|(?:--env=|-e=?)?(["']?)([A-Za-z_]\w*)[ \t]*=)`)
	shellBoundary = regexp.MustCompile(`[ \t\x60;|&<>"]|\\[nrt"]`)
	logLiteral    = regexp.MustCompile(`^\\"(?:\\\\\\.|\\\\|\\[^"\\]|[^"\\\r\n])*\\"`)
)

func passwordVariable(name string) bool {
	return (passwordName.MatchString(name) || passwordSuffix.MatchString(name)) &&
		!strings.HasSuffix(strings.ToUpper(name), "_FILE")
}

// Only parse shell words and serialized log bindings here. A line-leading
// name recognized by the dotenv detector belongs to it even when it chose
// to skip a comment, placeholder or reference.
func (s *scan) assignments(line string, offset int) {
	first := assignment.FindStringSubmatchIndex(line)
	quotedEnd := 0
	for _, m := range binding.FindAllStringSubmatchIndex(line, -1) {
		if m[0] < quotedEnd {
			continue
		}
		if m[4] < 0 {
			break
		}
		if line[m[0]] == '&' && strings.Contains(line[strings.LastIndexAny(line[:m[0]], " \t")+1:m[0]], "?") {
			continue // a URL query, not a shell binding
		}
		name := line[m[4]:m[5]]
		leading := first != nil && first[2] == m[4]
		field := bindingValue(line, m, leading && passwordName.MatchString(name))
		if field.quote != 0 {
			quotedEnd = field.End
		}
		if leading && secretName.MatchString(name) {
			continue
		}
		value := line[field.Start:field.End]
		start := offset + field.Start
		switch {
		case passwordVariable(name):
			s.passwordValue(value, start, passwordSite{syntax: assignmentValue, quote: field.quote})
		case secretName.MatchString(name):
			if field.quote != 0 {
				value = string(field.quote) + value + string(field.quote)
				start--
			}
			s.environment(name, value, start)
		}
	}
}

type boundValue struct {
	span
	quote byte
}

func bindingValue(line string, m []int, standalone bool) boundValue {
	start := m[1]
	if m[2] < m[3] {
		literal := quoted.FindString(line[m[2]:])
		if literal == "" {
			return boundValue{}
		}
		return boundValue{span{start, m[2] + len(literal) - 1}, literal[0]}
	}
	raw := line[start:]
	if m[5] != start-1 || strings.HasPrefix(raw, "=") {
		return boundValue{} // comparisons, not shell assignments
	}
	if literal := quoted.FindString(raw); literal != "" {
		return boundValue{span{start + 1, start + len(literal) - 1}, literal[0]}
	}
	if literal := logLiteral.FindString(raw); literal != "" {
		return boundValue{span{start + 2, start + len(literal) - 2}, '"'}
	}
	// Preserve spaces in standalone PW/PWD values. A compact name such
	// as PGPASSWORD instead introduces a shell word before the program.
	boundary := shellBoundary
	if standalone {
		boundary = comment
	}
	if i := boundary.FindStringIndex(raw); i != nil {
		raw = raw[:i[0]]
	}
	return boundValue{span: span{start, start + len(raw)}}
}
