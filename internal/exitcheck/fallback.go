package exitcheck

import (
	"regexp"

	"github.com/sleepycroc/igy/internal/token"
)

const longOption = `--(?:password|passwd|api-?key|token|secret|client-secret|access-key)`

// Match an indicator, not the value it governs. A field needs a separator
// so that prose such as "reset the password" is not a credential binding.
// A handle's type label (including an ASCII typo) is not a field either.
var indicator = regexp.MustCompile(`(?i)(?:^|[^\w$⟦\[-])(` +
	longOption + `\b|(?:-H)?(?:authorization|bearer)\b|` + credentialName + `["']?\s*(?:[:=]|->))`)

// Decision 47: collect evidence across the whole operation before looking
// up any occurrence. Never reset it at a newline, quote, or JSON sibling.
func (f *Fields) observe(text string) {
	for _, m := range indicator.FindAllStringSubmatchIndex(text, -1) {
		f.include(hintFor(text[m[2]:m[3]]))
	}
}

func (f *Fields) include(hint fieldHint) {
	if f.operation.kind == "" || hint.kind == token.KEY && f.operation.kind != token.KEY {
		f.operation = hint
	}
}

// Explicit field evidence wins over an argument exemption and retains the
// provider for suggestions. KEY and PW have the same destination restrictions.
func (f Fields) at(start int) fieldHint {
	if hint, ok := f.index[start]; ok {
		return hint
	}
	if start >= 0 && start < len(f.ordinary) && f.ordinary[start] {
		return fieldHint{}
	}
	return f.operation
}
