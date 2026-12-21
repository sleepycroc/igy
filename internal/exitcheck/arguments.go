package exitcheck

import (
	"regexp"
	"strings"
)

// Both the shell spelling and a JSON argv element use this exact list.
// Never treat a short option or a suffix of an unlisted flag as a credential.
const (
	longFlag = `--(?:password|passwd|api-?key|token|secret|client-secret|access-key)`
	space    = `(?:[ \t]|\\[tnr])`
)

var (
	argument = regexp.MustCompile(`(?i)(?:^|[^\w-])((?:\\?["'])?` + longFlag +
		`(?:\\?["'])?(?:` + space + `+|=)|bearer` + space + `+)`)
	argvOption = regexp.MustCompile(`(?i)^` + longFlag + `$`)
	jsonKey    = regexp.MustCompile(`(?i)^` + credentialName + `$`)
)

// Match escaped padding in serialized commands without decoding the whole
// string: blocks and masks must retain the caller's original byte offsets.
func argumentSpace(text string) int {
	n := 0
	for n < len(text) {
		switch {
		case text[n] == ' ' || text[n] == '\t':
			n++
		case text[n] == '\\' && n+1 < len(text) && strings.IndexByte("tnr", text[n+1]) >= 0:
			n += 2
		default:
			return n
		}
	}
	return n
}

func (s *fieldScanner) command(f fragment) {
	for _, m := range argument.FindAllStringSubmatchIndex(f.text, -1) {
		s.argument(f.drop(m[1]), hintFor(f.text[m[2]:m[3]]))
	}
}

func (s *fieldScanner) argument(value fragment, hint fieldHint) {
	value = value.drop(argumentSpace(value.text))
	if value.text == "" {
		return
	}
	switch {
	case strings.HasPrefix(value.text, `\"`), strings.HasPrefix(value.text, `\'`):
		endQuote := value.text[:2]
		value = value.drop(2)
		value.text, _, _ = strings.Cut(value.text, endQuote)
		s.index.mark(value.drop(argumentSpace(value.text)), hint)
	case value.text[0] == '"' || value.text[0] == '\'':
		s.pending, s.quote = hint, value.text[0]
		s.quoted(value.drop(1))
	default:
		if i := strings.IndexAny(value.text, " \t"); i >= 0 {
			value.text = value.text[:i]
		}
		s.index.mark(value, hint)
	}
}

// Track just the separators and strings needed for JSON fields and argv.
// A quoted key and its colon, or two array elements, can be on different
// lines. Hashes inside JSON strings never introduce comments.
type jsonCursor struct {
	key, option, value fieldHint
	depth              int
}

func jsonStart(text string) bool {
	if text[0] == '{' {
		return true
	}
	if text[0] != '[' {
		return false
	}
	rest := strings.TrimLeft(text[1:], " \t")
	return rest == "" || strings.ContainsRune(`"[{`, rune(rest[0]))
}

func (s *fieldScanner) jsonLine(f fragment) {
	j := &s.json
	for i := 0; i < len(f.text); i++ {
		switch f.text[i] {
		case ' ', '\t':
			continue
		case '{', '[':
			*j = jsonCursor{depth: j.depth + 1}
		case '}', ']':
			*j = jsonCursor{depth: max(0, j.depth-1)}
		case ':':
			*j = jsonCursor{depth: j.depth, value: j.key}
		case ',':
			*j = jsonCursor{depth: j.depth, value: j.option}
		case '"':
			part := f.drop(i + 1)
			part.text = part.text[:quoteEnd(part.text, '"')]
			s.jsonString(part)
			i += len(part.text) + 1
		default:
			if j.value.kind != "" {
				part := f.drop(i)
				if end := strings.IndexAny(part.text, ",]}"); end >= 0 {
					part.text = part.text[:end]
				}
				s.index.mark(part, j.value)
			}
			*j = jsonCursor{depth: j.depth}
		}
	}
}

func (s *fieldScanner) jsonString(part fragment) {
	j := &s.json
	hint := j.value
	*j = jsonCursor{depth: j.depth}
	if hint.kind != "" {
		s.index.mark(part, hint)
		s.index.mark(part.drop(argumentSpace(part.text)), hint)
	}
	switch {
	case jsonKey.MatchString(part.text):
		j.key = hintFor(part.text)
	case argvOption.MatchString(part.text):
		j.option = hintFor(part.text)
	default:
		s.command(part)
	}
}
