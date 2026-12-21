package detect

import (
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
)

// Evidence records why an attribution was made, never the surrounding text.
type Evidence string

// Attribution sources in decreasing order of trust.
const (
	Label   Evidence = "label"
	Prefix  Evidence = "prefix"
	Context Evidence = "context"
	Unknown Evidence = "unknown"
)

// KeyStatus reports formatting only. ExpectedLength is false for unknown formats.
type KeyStatus struct {
	Prefix         string
	ExpectedLength bool
	Truncated      bool
	Quoted         bool
	Whitespace     bool
}

var (
	assignment  = regexp.MustCompile(`^[ \t]*(?:export[ \t]+)?([A-Za-z_]\w*)[ \t]*=`)
	secretName  = regexp.MustCompile(`(?i)(^|_)(?:api_?key|key|token|secret|password|passwd)(?:_|$)`)
	placeholder = regexp.MustCompile(`(?i)^(?:your[_-].*|x+|<[^>]*>|change_?me|example|placeholder|replace_?me|\*+)$`)
	reference   = regexp.MustCompile(`\$\{[A-Za-z_]\w*\}|\$[A-Za-z_]\w*|%[A-Za-z_]\w*%|<[\w.-]+>|⟦[^⟦⟧\r\n]+⟧`)
)

// Determine shell quoting on the original line, before assignment trimming.
// Both generic and provider matches then see the same protected spans.
func referenceSpans(text string) [][]int {
	matches := reference.FindAllStringIndex(text, -1)
	protected := matches[:0]
	var quote byte
	cursor := 0
	for _, bounds := range matches {
		start := bounds[0]
		for cursor < start {
			c := text[cursor]
			cursor++
			switch {
			case c == '\n' || c == quote:
				quote = 0
			case c == '\\' && quote != '\'':
				cursor++
			case quote == 0 && (c == '\'' || c == '"'):
				quote = c
			}
		}
		switch text[start] {
		case '$':
			if quote == '\'' || cursor > start {
				continue
			}
			fallthrough
		case '%':
			name := strings.Trim(text[start:bounds[1]], "${}%")
			if _, status := keyFormat(name); status.ExpectedLength {
				continue
			}
		}
		protected = append(protected, bounds)
	}
	return protected
}

func (s *scan) keys() {
	for _, m := range privateKey.FindAllStringSubmatchIndex(s.text, -1) {
		if s.text[m[2]:m[3]] == s.text[m[4]:m[5]] {
			s.add(Key, span{m[0], m[1]}, specific)
		}
	}
	offset := 0
	for line := range strings.SplitSeq(s.text, "\n") {
		value := strings.TrimSuffix(line, "\r")
		if m := assignment.FindStringSubmatchIndex(value); m != nil {
			name := value[m[2]:m[3]]
			value = value[m[1]:]
			s.environment(name, value, offset+m[1])
		}
		for _, m := range keyPattern.FindAllStringIndex(value, -1) {
			base := offset + len(strings.TrimSuffix(line, "\r")) - len(value)
			s.add(Key, span{base + m[0], base + m[1]}, specific)
		}
		offset += len(line) + 1
	}
}

func (s *scan) environment(name, raw string, offset int) {
	if !secretName.MatchString(name) {
		return
	}
	value := strings.TrimLeftFunc(raw, unicode.IsSpace)
	start := offset + len(raw) - len(value)
	if strings.HasPrefix(value, `"`) || strings.HasPrefix(value, `'`) {
		start++
		value, _, _ = strings.Cut(value[1:], value[:1])
	} else {
		value, _, _ = strings.Cut(value, "#")
	}
	kind := Key
	if strings.Contains(strings.ToLower(name), "passw") {
		kind = Password
	} else {
		trimmed := strings.TrimLeftFunc(value, unicode.IsSpace)
		start += len(value) - len(trimmed)
		value = strings.TrimRightFunc(trimmed, unicode.IsSpace)
	}
	if clean := strings.TrimSpace(value); clean != "" && !placeholder.MatchString(clean) {
		s.add(kind, span{start, start + len(value)}, generic)
	}
}

func (s *scan) describe(f *Finding) {
	left := s.text[:f.Start]
	before := left[strings.LastIndexByte(left, '\n')+1:]
	after, _, _ := strings.Cut(s.text[f.End:], "\n")
	name := ""
	if m := assignment.FindStringSubmatch(before); m != nil {
		name = m[1]
		before = before[len(m[0]):]
	}
	f.Provider, f.ProviderEvidence = "unknown", Unknown
	f.Purpose, f.PurposeEvidence = "unknown", Unknown
	f.infer(filepath.Base(s.opts.Filename), Context)
	f.infer(name, Context)
	value := s.text[f.Start:f.End]
	if strings.HasPrefix(value, "-----BEGIN ") {
		f.Status = KeyStatus{Prefix: "-----BEGIN", ExpectedLength: true}
	} else if provider, status := keyFormat(value); provider != "" {
		f.Provider, f.ProviderEvidence = provider, Prefix
		f.Status = status
		f.infer(status.Prefix, Prefix)
	}
	f.infer(s.opts.Label, Label)
	after = strings.TrimSuffix(after, "\r")
	l := strings.TrimRightFunc(before, unicode.IsSpace)
	r := strings.TrimLeftFunc(after, unicode.IsSpace)
	leftQuote := strings.HasSuffix(l, `"`) || strings.HasSuffix(l, `'`)
	rightQuote := strings.HasPrefix(r, `"`) || strings.HasPrefix(r, `'`)
	f.Status.Quoted = leftQuote || rightQuote
	f.Status.Whitespace = (l == "" || leftQuote) && len(l) < len(before) ||
		(r == "" || rightQuote) && len(r) < len(after)
}

func keyFormat(value string) (string, KeyStatus) {
	match := keyPattern.FindStringSubmatch(value)
	if match == nil || match[0] != value {
		return "", KeyStatus{}
	}
	for i, prefix := range match[1:] {
		if prefix == "" {
			continue
		}
		rule := keyRules[i]
		body := match[0][len(prefix):]
		return rule.provider, KeyStatus{
			Prefix:         strings.Clone(prefix),
			ExpectedLength: rule.length.MatchString(body),
			Truncated:      len(body) < rule.minimum,
		}
	}
	return "", KeyStatus{}
}

func (f *Finding) infer(source string, evidence Evidence) {
	for _, word := range strings.FieldsFunc(strings.ToLower(source), func(r rune) bool {
		return r == '_' || r == '.' || r == '-' || r == ' '
	}) {
		switch word {
		case "openai", "anthropic", "google", "github", "aws", "stripe", "slack", "gitlab", "npm":
			f.Provider, f.ProviderEvidence = word, evidence
		case "test", "live", "prod", "production", "dev", "staging", "local", "sandbox", "admin":
			f.Purpose, f.PurposeEvidence = word, evidence
		}
	}
}
