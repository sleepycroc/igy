package exitcheck

import (
	"regexp"
	"strings"

	"github.com/sleepycroc/igy/internal/token"
)

// A value carries its field's classification, not the plaintext or the
// surrounding line. All positions are byte offsets in the original input.
type fieldHint struct {
	kind    token.Type
	service string
}

func hintFor(name string) fieldHint {
	name = strings.ToLower(name)
	return fieldHint{kind: credentialKind(name), service: provider(name)}
}

type fieldIndex map[int]fieldHint

// CredentialPositions identifies credential values for masking, annotation
// and exit policy. Keep the untrimmed start for exact registered passwords.
func CredentialPositions(text string) map[int]token.Type {
	fields := ScanFields(text)
	result := make(map[int]token.Type, len(fields.index))
	for offset, hint := range fields.index {
		result[offset] = hint.kind
	}
	for _, span := range token.Scan(text) {
		if kind := fields.Kind(span.Start); kind != "" {
			result[span.Start] = kind
		}
	}
	return result
}

type fragment struct {
	text string
	base int
}

func (f fragment) drop(n int) fragment {
	return fragment{text: f.text[n:], base: f.base + n}
}

func (f fragment) trim() fragment {
	return f.drop(len(f.text) - len(strings.TrimLeft(f.text, " \t")))
}

func (index fieldIndex) mark(f fragment, hint fieldHint) {
	if hint.kind == "" {
		return
	}
	// A scalar can contain several words or adjacent handles.
	word := true
	for i, r := range f.text {
		space := r == ' ' || r == '\t'
		if i == 0 || word && !space || r == '⟦' {
			index[f.base+i] = hint
		}
		word = space
	}
}

const credentialName = `(?:` + field + `|key)`

var (
	assignment = regexp.MustCompile(`(?i)(?:^|[^\w-])(` + credentialName + `)["']?[ \t]*:`)
	dotenv     = regexp.MustCompile(`(?i)^(?:export[ \t]+)?(` + credentialName + `)(?:[ \t]+=[ \t]*|=[ \t]+)`)
	mappingKey = regexp.MustCompile(`^(?:[\w.-]+|"[^"]+"|'[^']+')[ \t]*:(?:[ \t]|$)`)
	blockStyle = regexp.MustCompile(`^[|>](?:[+-]?[1-9]?|[1-9][+-])$`)
)

// Fields retains original byte positions, including JSON escape boundaries.
type Fields struct {
	index     fieldIndex
	padding   map[int]int
	operation fieldHint
	ordinary  []bool
}

// Kind reports the contextual credential type or the empty type.
func (f Fields) Kind(start int) token.Type {
	return f.at(start).kind
}

// ContentStart skips the tail of a JSON whitespace escape if a raw detector
// counted it as part of a word. Exact stored byte spans must not be shifted.
func (f Fields) ContentStart(start int) int {
	return max(start, f.padding[start])
}

type fieldScanner struct {
	Fields
	pending fieldHint
	json    jsonCursor
	indent  int
	quote   byte
	block   bool
}

// ScanFields tokenizes assignments, arguments and structured fields once.
func ScanFields(text string) Fields {
	s := fieldScanner{Fields: Fields{index: make(fieldIndex), ordinary: make([]bool, len(text))}}
	for base := 0; base < len(text); {
		raw, _, _ := strings.Cut(text[base:], "\n")
		line := fragment{text: strings.TrimSuffix(raw, "\r"), base: base}
		base += len(raw) + 1
		// Collect indicators before any syntax-specific path can consume
		// this line as a continuation, block body, or nested object.
		s.observe(withoutComment(line.text))
		s.line(line)
	}
	return s.Fields
}

func (s *fieldScanner) line(line fragment) {
	if s.quote != 0 {
		line = s.quoted(line)
	}
	body := line.trim()
	if body.text == "" || body.text[0] == '#' {
		return
	}
	if len(s.json.stack) > 0 {
		s.jsonLine(body)
		return
	}
	indent := body.base - line.base
	item := strings.HasPrefix(body.text, "- ") || strings.HasPrefix(body.text, "-\t")
	if s.pending.kind != "" {
		if indent > s.indent && s.block {
			s.index.mark(body, s.pending)
			return
		}
		hint := s.pending
		s.pending, s.block = fieldHint{}, false
		if indent > s.indent && !item && !mappingKey.MatchString(body.text) {
			body.text = withoutComment(body.text)
			s.value(body, hint)
			return
		}
	}
	// Compare the dash with the previous field, then measure a new key
	// from its actual column, just like the following keys in this item.
	s.startField(body, line.base, item)
}

func (s *fieldScanner) startField(body fragment, base int, item bool) {
	if item {
		body = body.drop(1).trim()
		if body.text == "" || body.text[0] == '#' {
			return
		}
	}
	if jsonStart(body.text) {
		s.jsonLine(body)
		return
	}
	body.text = withoutComment(body.text)
	s.assignment(body, body.base-base)
}

func (s *fieldScanner) assignment(body fragment, indent int) {
	// Dotenv also permits whitespace around '='. An ensuing assignment
	// still starts a new field rather than supplying the empty value.
	if m := dotenv.FindStringSubmatchIndex(body.text); m != nil {
		value := body.drop(m[1])
		value.text = strings.TrimRight(value.text, " \t")
		end := wordEnd(value.text)
		name, _, pair := strings.Cut(value.text[:end], "=")
		if end == len(value.text) && (!pair || !envName.MatchString(name)) {
			s.shellValue(value, hintFor(body.text[m[2]:m[3]]))
			return
		}
	}
	matches := assignment.FindAllStringSubmatchIndex(body.text, -1)
	if len(matches) == 0 {
		s.command(body)
		return
	}
	m := matches[0]
	// Nested keys in a flow mapping are fields, unlike a quoted argument
	// containing the same punctuation in an ordinary command.
	lead := strings.TrimSpace(body.text[:m[2]])
	if lead != "" && lead != `"` && lead != "'" {
		if !mappingKey.MatchString(body.text) || !strings.Contains(lead, "{") {
			s.command(body)
			return
		}
		for _, pair := range matches {
			value := body.drop(pair[1]).trim()
			value.text = value.text[:wordEnd(value.text)]
			s.shellValue(value, hintFor(body.text[pair[2]:pair[3]]))
		}
		return
	}
	hint := hintFor(body.text[m[2]:m[3]])
	value := body.drop(m[1]).trim()
	if value.text == "" || blockStyle.MatchString(strings.TrimSpace(value.text)) {
		s.pending, s.indent, s.block = hint, indent, value.text != ""
		return
	}
	s.value(value, hint)
}

func (s *fieldScanner) value(f fragment, hint fieldHint) {
	if f.text == "" {
		return
	}
	if f.text[0] == '\'' || f.text[0] == '"' {
		s.pending, s.quote = hint, f.text[0]
		s.command(s.quoted(f.drop(1)))
		return
	}
	s.index.mark(f, hint)
	s.command(f)
}

func (s *fieldScanner) quoted(f fragment) fragment {
	end := quoteEnd(f.text, s.quote)
	if f.text == "" {
		// A registered value may start with the newline after its quote.
		s.index[f.base] = s.pending
	}
	s.index.mark(fragment{text: f.text[:end], base: f.base}, s.pending)
	if end == len(f.text) {
		return f.drop(end)
	}
	s.pending, s.quote = fieldHint{}, 0
	return f.drop(end + 1)
}

// quoteEnd returns len(text) when the quote continues on another line.
func quoteEnd(text string, quote byte) int {
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '\\':
			i++
		case quote:
			if quote == '\'' && i+1 < len(text) && text[i+1] == quote {
				i++
				continue
			}
			return i
		}
	}
	return len(text)
}

func withoutComment(text string) string {
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '#':
			if i == 0 || text[i-1] == ' ' || text[i-1] == '\t' {
				return text[:i]
			}
		case '\'', '"':
			i += 1 + quoteEnd(text[i+1:], text[i])
		case '\\':
			i++
		}
	}
	return text
}
