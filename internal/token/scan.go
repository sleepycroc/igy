package token

import "regexp"

// Span gives half-open byte offsets into the scanned text. Token is usable only when Err is nil.
type Span struct {
	Err   error
	Token Token
	Start int
	End   int
}

// Prefer complete brackets even around illegal characters. Recover at a
// second opener, and recognize a missing opener by the type-like prefix.
var candidate = regexp.MustCompile(`⟦[^⟦⟧]*⟧|⟦[^\s⟦⟧]*|[A-Za-z]+:[^\s⟦⟧]*⟧`)

// Scan returns left-to-right, non-overlapping candidates, including malformed
// and bad-check handles. An unmatched opener extends to whitespace or a bracket.
func Scan(text string) []Span {
	var spans []Span
	for offset := 0; offset < len(text); {
		loc := candidate.FindStringIndex(text[offset:])
		if loc == nil {
			break
		}
		start, end := offset+loc[0], offset+loc[1]
		t, err := Parse(text[start:end])
		spans = append(spans, Span{Start: start, End: end, Token: t, Err: err})
		offset = end
	}
	return spans
}
