package detect

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/sleepycroc/igy/internal/exitcheck"
)

var (
	userArg = regexp.MustCompile(`(?:^|[\s"'\x60(;|&])` + exitcheck.UserOption + `(?:=|[ \t]+)`)
	element = regexp.MustCompile(`(?i)<(` + fieldName + `)(?:\s+[^<>]*)?>([^<]*)</(\w+)\s*>`)
	scheme  = regexp.MustCompile(`[a-zA-Z][\w+.-]*://`)
	userURL = regexp.MustCompile(`^` + exitcheck.UserinfoSlot)
)

func (s *scan) passwordArguments() {
	for _, m := range userArg.FindAllStringIndex(s.text, -1) {
		start := m[1]
		raw := s.text[start:]
		site := passwordSite{syntax: attachedValue}
		if literal := quoted.FindString(raw); literal != "" {
			site.quote = literal[0]
			raw = literal[1 : len(literal)-1]
			start++
		} else {
			raw = beforeDelimiter(raw, " \t\r\n;|&<>`")
		}
		if _, value, ok := strings.Cut(raw, ":"); ok {
			s.passwordValue(value, start+len(raw)-len(value), site)
		}
	}
}

func (s *scan) passwordElements() {
	for _, m := range element.FindAllStringSubmatchIndex(s.text, -1) {
		if strings.EqualFold(s.text[m[2]:m[3]], s.text[m[6]:m[7]]) {
			s.passwordValue(s.text[m[4]:m[5]], m[4], passwordSite{syntax: literalValue})
		}
	}
}

// Bound each URL before looking for the last @. A second URL in a
// connection list must not become part of the first URL's userinfo.
func (s *scan) urlPasswords() {
	urls := scheme.FindAllStringIndex(s.text, -1)
	authorities := make([][]int, 0, len(urls))
	for i, m := range urls {
		end := len(s.text)
		if i+1 < len(urls) {
			end = urls[i+1][0]
		}
		start := m[1]
		body := beforeDelimiter(s.text[start:end], " \t\r\n\"`")
		if strings.Contains(body, "?") {
			s.queryPasswords(body, start)
		}
		authority := beforeDelimiter(body, "/?#")
		at := strings.LastIndexByte(authority, '@')
		if at < 0 || !userURL.MatchString(s.text[start-3:start+len(authority)]) {
			continue
		}
		_, value, ok := strings.Cut(authority[:at], ":")
		host := beforeDelimiter(authority[at+1:], ":,'")
		if !ok || host == "" {
			continue
		}
		s.passwordValue(value, start+at-len(value), passwordSite{syntax: literalValue})
		authorities = append(authorities, []int{start, start + at + 1 + len(host)})
	}
	// A password followed by @ and a dotted host looks like an email.
	s.exclude(authorities, func(m candidate) bool { return m.Type == Email })
}

func (s *scan) queryPasswords(body string, start int) {
	base := beforeDelimiter(body, "#'")
	_, query, ok := strings.Cut(base, "?")
	if !ok {
		return
	}
	pos := start + len(base) - len(query)
	for part := range strings.SplitSeq(query, "&") {
		key, value, assigned := strings.Cut(part, "=")
		name, err := url.PathUnescape(key)
		if assigned && err == nil && passwordVariable(name) {
			// Decode only for exclusions. Spans and replay use the original
			// spelling, including percent-encoded delimiters as in userinfo.
			decoded, decodeErr := url.PathUnescape(value)
			if decodeErr != nil || !excludedPassword(decoded) {
				s.passwordValue(value, pos+len(key)+1, passwordSite{syntax: literalValue})
			}
		}
		pos += len(part) + 1
	}
}
