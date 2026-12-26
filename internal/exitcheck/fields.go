package exitcheck

import (
	"regexp"
	"strings"

	"github.com/sleepycroc/igy/internal/token"
)

// Decision 49: no word boundaries, syntax requirements, or argument
// exemptions. "cred" includes credential; "pw" retains PW_TEST and pwd.
// Surrounding name characters are only for provider and type suggestions.
var indicator = regexp.MustCompile(`(?i)[\w-]*(?:` + PasswordPart + `|secret|token|key|auth|bearer|` +
	`cred|cookie|session|private|cert|sig)[\w-]*`)

// UserinfoSlot is deliberately broad; discovery also requires a scheme and
// a password separator inside the authority. Embedded quotes can be part
// of a URL (o'brien) or wrap an option.
const UserinfoSlot = `://[^\s"']*(?:["'][^\s"',}\]][^\s"']*)*@`

// UserOption matches the long and short user flags, including short flag clusters.
const UserOption = `(?:--user|-[a-zA-Z0-9]*u)`

var passwordSlot = regexp.MustCompile(UserinfoSlot + `|(?:^|[\s"',;|&\[(])` + UserOption)

type fieldHint struct {
	kind    token.Type
	service string
}

func hintFor(name string) fieldHint {
	name = strings.ToLower(name)
	return fieldHint{kind: credentialKind(name), service: provider(name)}
}

// Fields has one operation-wide policy. Nearby names refine diagnostic
// attribution only; KEY and PW impose identical destination restrictions.
type Fields struct {
	index     map[int]fieldHint
	padding   map[int]int
	operation fieldHint
}

// ScanFields considers literal text and each JSON- or percent-decoded spelling.
// Decoding can introduce an indicator but cannot undo a literal match.
func ScanFields(text string) Fields {
	return ScanLiveFields(text, nil)
}

// ScanLiveFields trusts only valid handles confirmed live by the caller.
// Without a vault view, all bytes remain credential evidence.
func ScanLiveFields(text string, live func(token.Token) bool) Fields {
	var fields Fields
	for view := (sourceText{text: policyText(text, live)}); ; {
		fields.observe(view)
		next, ok := view.unescape()
		if !ok {
			return fields
		}
		fields.recordPadding(next)
		view = next
	}
}

// Random IDs and their check characters can spell "pw", "sig", etc.
// Neutralize only that suffix of validated handles. The type, label and
// surrounding operation remain evidence, at their original byte offsets.
func policyText(text string, live func(token.Token) bool) string {
	if live == nil || !strings.Contains(text, "⟦") {
		return text
	}
	var masked []byte
	for _, span := range token.Scan(text) {
		if span.Err != nil || !live(span.Token) {
			continue
		}
		if masked == nil {
			masked = []byte(text)
		}
		start := span.Start + len("⟦:") + len(span.Token.Type())
		if label := span.Token.Label(); label != "" {
			start += len(label) + len("_")
		}
		for i := start; i < span.End-len("⟧"); i++ {
			masked[i] = '0'
		}
	}
	if masked == nil {
		return text
	}
	return string(masked)
}

func (f *Fields) observe(view sourceText) {
	if f.operation.kind == "" && passwordSlot.MatchString(view.text) {
		f.operation = fieldHint{kind: token.PW}
	}
	start := 0
	for _, m := range indicator.FindAllStringIndex(view.text, -1) {
		hint := hintFor(view.text[m[0]:m[1]])
		if f.index == nil {
			f.operation = hint
			f.index = make(map[int]fieldHint)
		}
		// A comment still triggers the policy. Do not let a name in it
		// relabel a preceding credential or change its provider.
		gap := view.text[start:m[0]]
		start = m[1]
		if strings.LastIndexByte(gap, '#') > strings.LastIndexByte(gap, '\n') {
			continue
		}
		f.operation = hint
		rest := strings.TrimLeft(view.text[m[1]:], " \t\r\n=:\"',")
		if rest != "" {
			f.index[view.raw(len(view.text)-len(rest))] = hint
		}
	}
}

func (f Fields) at(start int) fieldHint {
	if hint, ok := f.index[start]; ok {
		return hint
	}
	return f.operation
}

// Kind returns a credential class at every offset of a flagged operation.
func (f Fields) Kind(start int) token.Type {
	return f.at(start).kind
}

// CredentialPositions includes every handle plus named value starts.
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
