package exitcheck

import (
	"encoding/json"
	"iter"
	"net/url"
	"regexp"
	"strings"
)

// Decode escape sequences even in a JSON fragment embedded in a command.
// Each successful pass shortens the text. Keep original byte boundaries
// so a refusal points to the actual spelling supplied by the caller.
const jsonEscape = `\\(?:["\\/bfnrt]|` +
	`u[dD][89aAbB][[:xdigit:]]{2}\\u[dD][c-fC-F][[:xdigit:]]{2}|u[[:xdigit:]]{4})`

var (
	escape   = regexp.MustCompile(`%[[:xdigit:]]{2}|` + jsonEscape)
	jsonOnly = regexp.MustCompile(jsonEscape)
	percent  = regexp.MustCompile(`%[[:xdigit:]]{2}`)
)

// DecodeLayers yields one step of each interpretation, including valid
// escapes in otherwise malformed prose. Callers that need all compositions
// can revisit each distinct result without discarding intermediate layers.
func DecodeLayers(text string) iter.Seq[string] {
	return func(yield func(string) bool) {
		decode := func(raw string) string {
			value, err := decodeEscape(raw)
			if err != nil {
				return raw
			}
			return value
		}
		backslash, triplet := strings.Contains(text, `\`), strings.Contains(text, "%")
		if backslash && !yield(jsonOnly.ReplaceAllStringFunc(text, decode)) {
			return
		}
		if triplet && !yield(percent.ReplaceAllStringFunc(text, decode)) {
			return
		}
		if backslash && triplet && !yield(escape.ReplaceAllStringFunc(text, decode)) {
			return
		}
		if strings.Contains(text, "+") {
			yield(strings.ReplaceAll(text, "+", " "))
		}
	}
}

type sourceText struct {
	text    string
	offsets []int
}

// EscapeUnit is the source byte range of one JSON escape sequence.
type EscapeUnit struct{ Start, End int }

// JSONEscapeUnits maps each byte boundary strictly inside an escape unit to
// that unit, so a replacement can either avoid or cover it whole.
func JSONEscapeUnits(text string) map[int]EscapeUnit {
	var units map[int]EscapeUnit
	for _, m := range jsonOnly.FindAllStringIndex(text, -1) {
		if units == nil {
			units = make(map[int]EscapeUnit)
		}
		for i := m[0] + 1; i < m[1]; i++ {
			units[i] = EscapeUnit{Start: m[0], End: m[1]}
		}
	}
	return units
}

// DecodedViews yields each JSON layer with literal percent triplets intact,
// then mixed URL/JSON layers if present. The caller scans raw bytes as well.
func DecodedViews(text string) iter.Seq2[string, func(int) int] {
	return func(yield func(string, func(int) int) bool) {
		mixed := strings.Contains(text, "%")
		for _, pattern := range []*regexp.Regexp{jsonOnly, escape} {
			if pattern == escape && !mixed {
				break
			}
			for view := (sourceText{text: text}); ; {
				next, ok := view.decode(pattern)
				if !ok {
					break
				}
				if !yield(next.text, next.raw) {
					return
				}
				mixed = mixed || strings.Contains(next.text, "%")
				view = next
			}
		}
	}
}

func (s sourceText) raw(i int) int {
	if s.offsets == nil {
		return i
	}
	return s.offsets[i]
}

func (s sourceText) unescape() (sourceText, bool) {
	return s.decode(escape)
}

func (s sourceText) decode(pattern *regexp.Regexp) (sourceText, bool) {
	if !strings.ContainsAny(s.text, `\%`) {
		return sourceText{}, false
	}
	matches := pattern.FindAllStringIndex(s.text, -1)
	if len(matches) == 0 {
		return sourceText{}, false
	}
	out := make([]byte, 0, len(s.text))
	offsets := make([]int, 0, len(s.text)+1)
	start := 0
	for _, m := range matches {
		decoded, err := decodeEscape(s.text[m[0]:m[1]])
		if err != nil {
			continue
		}
		out = append(out, s.text[start:m[0]]...)
		for i := start; i < m[0]; i++ {
			offsets = append(offsets, s.raw(i))
		}
		out = append(out, decoded...)
		for range len(decoded) {
			offsets = append(offsets, s.raw(m[0]))
		}
		start = m[1]
	}
	out = append(out, s.text[start:]...)
	for i := start; i <= len(s.text); i++ {
		offsets = append(offsets, s.raw(i))
	}
	return sourceText{text: string(out), offsets: offsets}, len(out) < len(s.text)
}

func decodeEscape(raw string) (string, error) {
	if raw[0] == '%' {
		return url.PathUnescape(raw)
	}
	var decoded string
	err := json.Unmarshal([]byte(`"`+raw+`"`), &decoded)
	return decoded, err
}

func (f *Fields) recordPadding(s sourceText) {
	for i, r := range s.text {
		if !strings.ContainsRune(" \t\r\n", r) || s.raw(i+1) == s.raw(i)+1 {
			continue
		}
		if f.padding == nil {
			f.padding = make(map[int]int)
		}
		for k := s.raw(i) + 1; k < s.raw(i+1); k++ {
			f.padding[k] = s.raw(i + 1)
		}
	}
}

// ContentStart preserves escaped whitespace when a raw detector consumes
// the tail of the escape as part of the following word.
func (f Fields) ContentStart(start int) int {
	return max(start, f.padding[start])
}
