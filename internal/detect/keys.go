package detect

import (
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	"github.com/sleepycroc/igy/internal/exitcheck"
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
	secretName  = regexp.MustCompile(`(?i)(^|_)(?:api_?key|key|token|secret)(?:_|$)`)
	keyTemplate = regexp.MustCompile(`(?i)^` + exitcheck.Template + `$`)
	reference   = regexp.MustCompile(`\$\{\{[^\r\n]*?\}\}|\$\{[A-Za-z_]\w*[^}\r\n]*\}|\$[A-Za-z_]\w*|` +
		`%[A-Za-z_]\w*%|<[\w.-]+>|⟦[^⟦⟧\r\n]+⟧`)
)

// IsPlaceholderOrReference checks a decoded dotenv value and its source
// literal. Import recognizes unquoted Windows references as well as shell ones.
func IsPlaceholderOrReference(value, literal string) bool {
	var quote byte
	if len(literal) >= 2 && (literal[0] == '"' || literal[0] == '\'') && literal[len(literal)-1] == literal[0] {
		quote = literal[0]
		literal = literal[1 : len(literal)-1]
	}
	return placeholder.MatchString(strings.TrimSpace(value)) || templateValue(strings.TrimSpace(literal), quote, true)
}

// A provider-like variable name is not a key, even inside a quoted
// placeholder. A complete provider credential after a dollar is different.
func referenceSpans(text string) [][]int {
	matches := reference.FindAllStringIndex(text, -1)
	protected := matches[:0]
	for _, bounds := range matches {
		ref := text[bounds[0]:bounds[1]]
		if ref[0] == '$' || ref[0] == '%' {
			name := strings.Trim(ref, "${}%")
			if _, status := keyFormat(name); status.ExpectedLength {
				continue
			}
		}
		protected = append(protected, bounds)
	}
	return protected
}

// Whole placeholders stay visible regardless of the surrounding quotes.
// Embedded syntax only disqualifies an assignment when it is a template.
func templateValue(value string, quote byte, windows bool) bool {
	for _, bounds := range referenceSpans(value) {
		start, end := bounds[0], bounds[1]
		if start == 0 && end == len(value) && value[start] != '%' {
			return true
		}
		switch value[start] {
		case '$':
			if quote != '\'' && (start == 0 || value[start-1] != '\\') {
				return true
			}
		case '%':
			// Provider-named template slots also occur in plain text
			// independent of cmd.exe expansion.
			if quote == 0 && (windows || keyPattern.MatchString(value[start+1:end-1])) {
				return true
			}
		}
	}
	return false
}

func (s *scan) keys() {
	s.passwords()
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
			key := value[m[0]:m[1]]
			if keyTemplate.MatchString(key) {
				if _, status := keyFormat(key); !status.ExpectedLength {
					continue
				}
			}
			base := offset + len(strings.TrimSuffix(line, "\r")) - len(value)
			s.add(Key, span{base + m[0], base + m[1]}, specific)
		}
		offset += len(line) + 1
	}
}

func (s *scan) environment(name, raw string, offset int) {
	if passwordName.MatchString(name) {
		s.passwordValue(raw, offset, passwordSite{syntax: assignmentValue})
		return
	}
	if !secretName.MatchString(name) {
		return
	}
	value := strings.TrimLeftFunc(raw, unicode.IsSpace)
	start := offset + len(raw) - len(value)
	var quote byte
	if strings.HasPrefix(value, `"`) || strings.HasPrefix(value, `'`) {
		quote = value[0]
		start++
		value, _, _ = strings.Cut(value[1:], value[:1])
	} else {
		// Whitespace separating an unquoted value from a comment belongs
		// to the assignment, not to the detected password's spelling.
		if before, _, comment := strings.Cut(value, "#"); comment {
			value = strings.TrimRight(before, " \t")
		}
	}
	trimmed := strings.TrimLeftFunc(value, unicode.IsSpace)
	start += len(value) - len(trimmed)
	value = strings.TrimRightFunc(trimmed, unicode.IsSpace)
	clean := strings.TrimSpace(value)
	if clean == "" || placeholder.MatchString(clean) {
		return
	}
	ext := strings.ToLower(filepath.Ext(s.opts.Filename))
	if !templateValue(clean, quote, ext == ".cmd" || ext == ".bat") {
		s.add(Key, span{start, start + len(value)}, generic)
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
