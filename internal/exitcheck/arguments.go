package exitcheck

import (
	"encoding/json"
	"regexp"
	"strings"
	"unicode/utf8"
)

var (
	argvOption = regexp.MustCompile(`(?i)^` + longOption + `$`)
	fieldName  = regexp.MustCompile(`(?i)^` + credentialName + `$`)
	shellName  = regexp.MustCompile(`(?:^|/)(?:sh|bash|dash|zsh|ksh|ash)$`)
)

// A command string is shell source; an argv element is already one word.
// Keep the surrounding container when a nested object or array closes.
type jsonCursor struct {
	next    fieldHint
	stack   []byte
	key     bool
	script  bool
	shell   bool
	literal bool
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

func (j jsonCursor) object() bool {
	return len(j.stack) != 0 && j.stack[len(j.stack)-1] == '{'
}

func (s *fieldScanner) jsonLine(f fragment) {
	j := &s.json
	for i := 0; i < len(f.text); i++ {
		switch f.text[i] {
		case ' ', '\t', ':':
			continue
		case '{', '[':
			*j = jsonCursor{stack: append(j.stack, f.text[i]), key: f.text[i] == '{'}
		case '}', ']':
			if len(j.stack) != 0 {
				*j = jsonCursor{stack: j.stack[:len(j.stack)-1]}
			}
		case ',':
			j.key = j.object()
		case '"':
			part := f.drop(i + 1)
			part.text = part.text[:quoteEnd(part.text, '"')]
			s.jsonString(part)
			i += len(part.text) + 1
		default:
			part := f.drop(i)
			if end := strings.IndexAny(part.text, ",]}"); end >= 0 {
				part.text = part.text[:end]
			}
			s.index.mark(part, j.next)
			*j = jsonCursor{stack: j.stack}
			i += len(part.text) - 1
		}
	}
}

func (s *fieldScanner) jsonString(part fragment) {
	decoded := part.text
	escaped := strings.ContainsRune(decoded, '\\')
	if escaped {
		if err := json.Unmarshal([]byte(`"`+part.text+`"`), &decoded); err != nil {
			// An incomplete tool fragment may still contain literal flags.
			decoded, escaped = part.text, false
		}
	}
	j := &s.json
	if j.key {
		j.key = false
		j.script = decoded == "command" || decoded == "cmd" || decoded == "script"
		if fieldName.MatchString(decoded) || strings.EqualFold(decoded, "Authorization") {
			j.next = hintFor(decoded)
			s.include(j.next)
		}
		return
	}
	value := fragment{text: decoded, base: part.base}
	s.observe(decoded)
	child := fieldScanner{Fields: s.Fields}
	if escaped {
		child.index = make(fieldIndex)
		child.ordinary = make([]bool, len(decoded))
		value.base = 0
	}
	hint, script := j.next, j.script
	j.next, j.script = fieldHint{}, false
	switch {
	case hint.kind != "":
		child.index.mark(value, hint)
		child.index.mark(value.trim(), hint)
	case script:
		child.script(value)
	case !j.object() && !j.literal:
		j.literal = decoded == "--"
		j.script = j.shell && scriptOption(decoded)
		j.shell = shellName.MatchString(decoded)
		j.next = child.option(value)
	}
	if escaped {
		s.project(part, decoded, child.Fields)
	}
}

func (s *fieldScanner) script(value fragment) {
	for value.text != "" {
		raw, _, more := strings.Cut(value.text, "\n")
		line := fragment{text: strings.TrimSuffix(raw, "\r"), base: value.base}
		if s.quote != 0 {
			line = s.quoted(line)
		}
		line.text = withoutComment(line.text)
		s.command(line)
		if !more {
			return
		}
		value = value.drop(len(raw) + 1)
	}
}

// Advance one decoded rune and one JSON spelling together. Ordinary UTF-8
// keeps its byte width; a supplementary escaped rune uses two \uXXXX units.
func (s *fieldScanner) project(raw fragment, decoded string, fields Fields) {
	at := 0
	for i, r := range decoded {
		if fields.ordinary[i] {
			s.ordinary[raw.base+at] = true
		}
		if hint, ok := fields.index[i]; ok {
			s.index[raw.base+at] = hint
		}
		start := at
		switch {
		case raw.text[at] != '\\':
			_, width := utf8.DecodeRuneInString(raw.text[at:])
			at += width
			continue
		case raw.text[at+1] != 'u':
			at += 2
		case r > 0xffff:
			at += 12
		default:
			at += 6
		}
		if strings.ContainsRune(" \t\r\n", r) {
			if s.padding == nil {
				s.padding = make(map[int]int)
			}
			for k := start + 1; k < at; k++ {
				s.padding[raw.base+k] = raw.base + at
			}
		}
	}
}
