package exitcheck

import (
	"regexp"
	"strings"
)

const longOption = `--(?:password|passwd|api-?key|token|secret|client-secret|access-key)`

var (
	keyword = regexp.MustCompile(`(?i)(?:^|[^\w$-])(` +
		longOption + `|` + credentialName + `|authorization|bearer)\b`)
	genericFiller = regexp.MustCompile(`(?i)\b` + filler)
)

// Decision 47: a missing precise match is not proof that a filler is safe.
// Carry keyword evidence across words (including handles), but never across
// command separators. This pass supplies only filler hints, not live policy.
func (s *fieldScanner) fallback(state *commandState, word fragment, rest string) {
	// Only a completed assignment prefix followed by an executable proves
	// an ordinary argument. The precise pass still inspects options/scripts.
	if state.assigned && state.executable && !state.source && state.next.kind == "" {
		return
	}
	// Each assignment in a prefix binds a separate value. A reference in
	// TOKEN=$TOKEN cannot supply context for the next MODE=... binding.
	if !state.executable && binding(word.text) {
		state.keyword = fieldHint{}
	}
	names := state.keywords(word, rest)
	for _, match := range genericFiller.FindAllStringIndex(word.text, -1) {
		for len(names) != 0 && names[0][3] <= match[0] {
			state.keyword = hintFor(word.text[names[0][2]:names[0][3]])
			names = names[1:]
		}
		pos := word.base + match[0]
		if state.keyword.kind != "" && s.index[pos].kind == "" {
			s.index[pos] = state.keyword
		}
	}
	if len(names) > 0 {
		last := names[len(names)-1]
		state.keyword = hintFor(word.text[last[2]:last[3]])
	}
}

func (state *commandState) keywords(word fragment, rest string) [][]int {
	// A wire or diagnostic type label is not a field name. Likewise,
	// "echo password" is prose, not an assignment or a credential flag.
	if strings.HasPrefix(word.text, "[") || strings.HasPrefix(word.text, "⟦") {
		return nil
	}
	if fieldName.MatchString(word.text) && !strings.HasPrefix(rest, "=") && !strings.HasPrefix(rest, ":") &&
		!strings.HasPrefix(rest, "->") && (state.executable || !strings.ContainsAny(word.text, "_-")) {
		return nil
	}
	names := keyword.FindAllStringSubmatchIndex(word.text, -1)
	// A quoted option or header starts at the beginning of an argument.
	// In a script, search the entire argument, including nested quotes.
	if len(names) != 0 && names[0][2] > 1 && state.executable && !state.source && unquoteWord(word).base != word.base {
		return nil
	}
	return names
}
