package exitcheck

import (
	"regexp"
	"strings"
)

var (
	envName = regexp.MustCompile(`^[a-zA-Z_]\w*$`)
	bearer  = regexp.MustCompile(`(?i)^(?:authorization:[ \t]*)?bearer[ \t]+`)
	envTool = regexp.MustCompile(`(?:^|/)env$`)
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
		value := line.drop(m[1])
		s.shellValue(fragment{text: value.text[:wordEnd(value.text)], base: value.base}, hintFor("Bearer"))
	}
	var state commandState
	for rest := line.trim(); rest.text != ""; {
		end := wordEnd(rest.text)
		if end == 0 {
			state = commandState{}
			rest = rest.drop(1).trim()
			continue
		}
		word := fragment{text: rest.text[:end], base: rest.base}
		rest = rest.drop(end).trim()
		// A shell script has its own command separators and assignment
		// prefixes. Scan its contents once, in the inner command.
		if s.checkFillers && (!state.shell || !state.source) {
			s.fallback(&state, word, rest.text)
		}
		s.word(&state, word)
	}
}

type commandState struct {
	keyword                                      fieldHint
	next                                         fieldHint
	assigned, executable, literal, shell, source bool
}

func scriptOption(word string) bool {
	return word == "-c" || word == "-lc"
}

func (s *fieldScanner) word(state *commandState, word fragment) {
	part := unquoteWord(word)
	switch {
	case state.literal:
		return
	case state.source && state.shell:
		state.source = false
		s.script(part)
	case state.next.kind != "":
		s.shellValue(word, state.next)
		state.next = fieldHint{}
	case part.text == "--":
		state.literal = true
	case !state.executable && (part.text == "export" || envTool.MatchString(part.text)):
		return
	case !state.executable && s.environment(word):
		state.assigned = true
	case !state.executable && proseBoundary(word.text):
		return
	default:
		if !state.executable {
			state.executable = true
			state.shell = shellName.MatchString(part.text)
		}
		state.source = scriptOption(part.text)
		state.next = s.option(word)
	}
}

func proseBoundary(word string) bool {
	return strings.HasPrefix(word, "[") || strings.HasPrefix(word, "⟦") || word[0] >= 128
}

func binding(text string) bool {
	name, _, ok := strings.Cut(text, "=")
	return ok && envName.MatchString(name)
}

func (s *fieldScanner) environment(word fragment) bool {
	if !binding(word.text) {
		return false
	}
	name, _, _ := strings.Cut(word.text, "=")
	if fieldName.MatchString(name) {
		s.shellValue(word.drop(len(name)+1), hintFor(name))
	}
	return true
}

func (s *fieldScanner) option(word fragment) fieldHint {
	part := unquoteWord(word)
	name, _, attached := strings.Cut(part.text, "=")
	valueStart := len(name) + 1
	name = unquoteWord(fragment{text: name}).text
	switch {
	case argvOption.MatchString(name):
		hint := hintFor(name)
		if !attached {
			return hint
		}
		s.shellValue(part.drop(valueStart), hint)
	case attached && strings.EqualFold(name, "--header"):
		s.header(unquoteWord(part.drop(valueStart)))
	case strings.Contains(part.text, ":") && bearer.MatchString(part.text):
		s.header(part)
	}
	return fieldHint{}
}

func (s *fieldScanner) header(part fragment) {
	if m := bearer.FindStringIndex(part.text); m != nil {
		s.shellValue(part.drop(m[1]), hintFor("Bearer"))
	}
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
