package detect

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/sleepycroc/igy/internal/exitcheck"
)

const fieldName = `(?:\w+_)?` + exitcheck.PasswordPart

var (
	member = regexp.MustCompile(`(?im)(?:^[ \t]*(?:-[ \t]+)?|[{,]\s*)` +
		`("(?:\\.|[^"\\\r\n])*"|'` + fieldName + `'|` + fieldName + `)\s*:`)
	memberName    = regexp.MustCompile(`(?i)^` + fieldName + `$`)
	numberLiteral = regexp.MustCompile(`^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$`)
	continuation  = regexp.MustCompile(`^[ \t]*([|>][-+]?)?[ \t]*(?:#[^\r\n]*)?\r?\n([ \t]+)`)
	yamlString    = regexp.MustCompile(`^'(?:''|[^'\r\n])*'`)
)

// IsPasswordMember checks a JSON member prefix without reading its value.
// The proxy supplies the original escaped spelling, just like the hook.
func IsPasswordMember(prefix string) bool {
	m := member.FindStringSubmatch(prefix)
	return m != nil && passwordKey(m[1])
}

func passwordKey(key string) bool {
	if key[0] == '"' && strings.Contains(key, `\`) {
		var decoded string
		return json.Unmarshal([]byte(key), &decoded) == nil && memberName.MatchString(decoded)
	}
	return memberName.MatchString(strings.Trim(key, `"'`))
}

// On the text path a whole document is scanned before its strings. The
// quotes hide line-start assignments from the original scanner, unlike
// format or registered matches already present in the outer document.
func (s *scan) memberCredentials(value string, start int) bool {
	if !assignment.MatchString(value) {
		return false
	}
	inner := collect(value, s.opts)
	for _, hit := range inner.matches {
		hit.Start += start
		hit.End += start
		s.matches = append(s.matches, hit)
	}
	return len(inner.matches) > 0
}

func (s *scan) passwordMembers() {
	for _, m := range member.FindAllStringSubmatchIndex(s.text, -1) {
		key := s.text[m[2]:m[3]]
		prefix := s.text[m[0]:m[2]]
		if !passwordKey(key) || strings.EqualFold(key, "pw") && strings.TrimSpace(prefix) == "" {
			continue // bare pw: is a chat marker
		}
		if strings.ContainsAny(prefix, "{,") {
			// JSON and flow mappings can both quote their keys. The value,
			// not the key's delimiter, determines whether it is a string.
			raw := strings.TrimLeft(s.text[m[1]:], " \t\r\n")
			s.passwordValue(raw, len(s.text)-len(raw), passwordSite{syntax: memberValue})
			continue
		}
		s.yamlPassword(m[1], len(prefix))
	}
}

func (s *scan) yamlPassword(start, indent int) {
	raw := s.text[start:]
	if m := continuation.FindStringSubmatchIndex(raw); m != nil {
		padding := raw[m[4]:m[5]]
		if len(padding) <= indent {
			return
		}
		start += m[1]
		raw = s.text[start:]
		if m[2] >= 0 {
			content := blockContent(raw, padding)
			s.passwordValue(content, start, passwordSite{syntax: literalValue})
			return
		}
		line := beforeDelimiter(raw, "\r\n")
		if strings.Contains(line, ": ") || strings.HasSuffix(line, ":") {
			return // indented mapping, not a scalar
		}
	}
	text := strings.TrimLeft(raw, " \t")
	if literal := yamlString.FindString(text); literal != "" {
		// A doubled apostrophe is data in YAML. Keep its source spelling.
		s.passwordValue(literal[1:len(literal)-1], start+len(raw)-len(text)+1,
			passwordSite{syntax: yamlValue, quote: '\''})
		return
	}
	s.passwordValue(raw, start, passwordSite{syntax: yamlValue})
}

// The first line's indentation precedes the span. Interior line breaks
// and padding are part of the exact spelling; a dedented sibling is not.
func blockContent(raw, padding string) string {
	end, pos := 0, 0
	for line := range strings.SplitSeq(raw, "\n") {
		if strings.TrimSpace(line) != "" {
			if pos != 0 && !strings.HasPrefix(line, padding) {
				break
			}
			end = pos + len(strings.TrimSuffix(line, "\r"))
		}
		pos += len(line) + 1
	}
	return raw[:end]
}
