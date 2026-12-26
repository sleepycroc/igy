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
	// Operators inside dotenv data are literal unless the right side
	// starts another binding, starts with space, or has command arguments.
	shellOperator = regexp.MustCompile(`(?:&&|\|\||[;|&])(?:[ \t]|[A-Za-z_]\w*=|[^ \t;|&]+[ \t]+\S)`)
	// A bare client or container command can follow a binding without
	// flags. Never consult PATH: discovery must be deterministic.
	clientCommand = regexp.MustCompile(`^(?:psql|mysql|mariadb|redis-cli|docker|podman|kubectl|client|` +
		`node|npm|npx|yarn|pnpm|python3?|pip|ruby|bundle|go|java|cargo|make|bash|sh|zsh|deno|bun|php)(?:[ \t]|$)`)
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
func (s *scan) assignments(line string, offset int) {
	quotedEnd := 0
	for _, m := range binding.FindAllStringSubmatchIndex(line, -1) {
		if m[0] < quotedEnd {
			continue
		}
		if m[4] < 0 {
			break // comment
		}
		// Query parameters belong to the URL scanner, not the shell.
		if line[m[0]] == '&' && strings.Contains(line[strings.LastIndexAny(line[:m[0]], " \t")+1:m[0]], "?") {
			continue
		}
		// Consume quoted words even for non-credentials: MODE="a # b"
		// must not hide the next assignment behind a spurious comment.
		field := bindingValue(line, m)
		if field.quote != 0 {
			quotedEnd = field.End
		}
		name := line[m[4]:m[5]]
		value := line[field.Start:field.End]
		switch {
		case passwordVariable(name):
			s.passwordValue(value, offset+field.Start, passwordSite{syntax: assignmentValue, quote: field.quote})
		case secretName.MatchString(name):
			s.environment(value, offset+field.Start, field.quote)
		}
	}
}

type boundValue struct {
	span
	quote byte
}

func bindingValue(line string, m []int) boundValue {
	start := m[1]
	if m[2] < m[3] {
		literal := quoted.FindString(line[m[2]:])
		if literal == "" {
			return boundValue{}
		}
		return boundValue{span{start, m[2] + len(literal) - 1}, literal[0]}
	}
	prefix := strings.TrimSpace(line[:m[4]])
	dotenv := prefix == "" || prefix == "export"
	if dotenv {
		start = len(line) - len(strings.TrimLeft(line[start:], " \t"))
	} else if m[5] != start-1 || strings.HasPrefix(line[start:], "=") {
		return boundValue{} // comparisons, not shell assignments
	}
	raw := line[start:]
	if start > m[1] && strings.HasPrefix(raw, "#") {
		return boundValue{}
	}
	if literal := quoted.FindString(raw); literal != "" {
		return boundValue{span{start + 1, start + len(literal) - 1}, literal[0]}
	}
	// A standalone dotenv value can literally contain backslash-quote.
	// Only an embedded assignment has an outer serialization layer.
	if literal := logLiteral.FindString(raw); !dotenv && literal != "" {
		return boundValue{span{start + 2, start + len(literal) - 2}, '"'}
	}
	if dotenv {
		raw = dotenvText(line[m[4]:m[5]], raw)
	} else if i := shellBoundary.FindStringIndex(raw); i != nil {
		raw = raw[:i[0]]
	}
	return boundValue{span: span{start, start + len(raw)}}
}

func dotenvText(name, raw string) string {
	// Keep the existing KEY comment convention. A password can contain
	// a literal hash, including one immediately after the equals sign.
	value := raw
	if passwordVariable(name) {
		if i := comment.FindStringIndex(raw); i != nil {
			value = raw[:i[0]]
		}
	} else {
		value, _, _ = strings.Cut(raw, "#")
	}
	value = strings.TrimRight(value, " \t")
	if op := shellOperator.FindStringIndex(value); op != nil {
		value = value[:op[0]]
	}
	if end := strings.IndexAny(value, " \t"); end >= 0 {
		tail := strings.TrimLeft(value[end:], " \t")
		if clientCommand.MatchString(tail) || strings.HasPrefix(tail, "/") ||
			strings.HasPrefix(tail, "./") || assignment.MatchString(tail) {
			value = value[:end]
		}
	}
	return strings.TrimRight(beforeDelimiter(value, "<>"), " \t")
}
