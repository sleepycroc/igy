package exitcheck

import (
	"regexp"
	"strings"
)

var (
	envName = regexp.MustCompile(`^[a-zA-Z_]\w*$`)
	bearer  = regexp.MustCompile(`(?i)^(?:authorization:[ \t]*)?bearer[ \t]+`)
)

// A shell word ends only at an unquoted separator. Keep the source spelling:
// even an empty pair of quotes consumes an argument.
func wordEnd(text string) int {
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case ' ', '\t', ';', '|', '&':
			return i
		case '\\':
			i++
		case '\'':
			end := strings.IndexByte(text[i+1:], '\'')
			if end < 0 {
				return len(text)
			}
			i += 1 + end
		case '"':
			i += 1 + quoteEnd(text[i+1:], text[i])
		}
	}
	return len(text)
}

func unquoteWord(word fragment) fragment {
	if len(word.text) >= 2 && (word.text[0] == '"' || word.text[0] == '\'') &&
		quoteEnd(word.text[1:], word.text[0]) == len(word.text)-2 {
		word = word.drop(1)
		word.text = word.text[:len(word.text)-1]
	}
	return word
}

// Only the assignment prefix of a simple command binds environment fields.
// After the executable, even NAME=value is an ordinary argument.
func (s *fieldScanner) command(line fragment) {
	if m := bearer.FindStringIndex(line.text); m != nil {
		line = line.drop(m[1])
		s.shellValue(fragment{text: line.text[:wordEnd(line.text)], base: line.base}, hintFor("Bearer"))
	}
	prefix := true
	options := true
	var next fieldHint
	for rest := line.trim(); rest.text != ""; {
		end := wordEnd(rest.text)
		if end == 0 {
			prefix, options, next = true, true, fieldHint{}
			rest = rest.drop(1).trim()
			continue
		}
		word := fragment{text: rest.text[:end], base: rest.base}
		rest = rest.drop(end).trim()
		switch {
		case !options:
			continue
		case next.kind != "":
			s.shellValue(word, next)
			next = fieldHint{}
		case word.text == "--":
			options = false
		case prefix && word.text == "export":
			continue
		case prefix && s.environment(word):
			continue
		case prefix && proseBoundary(word.text):
			// Prose or a diagnostic handle before a field is not a command.
			continue
		default:
			prefix = false
			next = s.option(word)
		}
	}
}

func proseBoundary(word string) bool {
	return strings.HasPrefix(word, "[") || strings.HasPrefix(word, "⟦") || word[0] >= 128
}

func (s *fieldScanner) environment(word fragment) bool {
	name, _, ok := strings.Cut(word.text, "=")
	if !ok || !envName.MatchString(name) {
		return false
	}
	if fieldName.MatchString(name) {
		s.shellValue(word.drop(len(name)+1), hintFor(name))
	}
	return true
}

func (s *fieldScanner) option(word fragment) fieldHint {
	part := unquoteWord(word)
	name, _, attached := strings.Cut(part.text, "=")
	switch {
	case argvOption.MatchString(name):
		hint := hintFor(name)
		if !attached {
			return hint
		}
		s.shellValue(part.drop(len(name)+1), hint)
	case strings.Contains(part.text, ":") && bearer.MatchString(part.text):
		s.shellValue(part.drop(len(bearer.FindString(part.text))), hintFor("Bearer"))
	}
	return fieldHint{}
}

func (s *fieldScanner) shellValue(word fragment, hint fieldHint) {
	for word.text != "" {
		i := strings.IndexAny(word.text, `\"'`)
		if i < 0 {
			s.index.mark(word, hint)
			return
		}
		s.index.mark(fragment{text: word.text[:i], base: word.base}, hint)
		word = word.drop(i)
		if word.text[0] == '\\' {
			s.index.mark(fragment{text: word.text[:1], base: word.base}, hint)
			word = word.drop(min(2, len(word.text)))
			continue
		}
		if word.text[0] == '\'' {
			if end := strings.IndexByte(word.text[1:], '\''); end >= 0 {
				s.index.mark(fragment{text: word.text[1 : end+1], base: word.base + 1}, hint)
				word = word.drop(end + 2)
				continue
			}
		}
		s.pending, s.quote = hint, word.text[0]
		word = s.quoted(word.drop(1))
	}
}
