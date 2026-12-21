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
var escape = regexp.MustCompile(`%[[:xdigit:]]{2}|\\(?:["\\/bfnrt]|` +
	`u[dD][89aAbB][[:xdigit:]]{2}\\u[dD][c-fC-F][[:xdigit:]]{2}|u[[:xdigit:]]{4})`)

type sourceText struct {
	text    string
	offsets []int
}

// DecodedViews yields each decoded layer and a mapping from its byte
// boundaries to the original input. The caller still scans literal text.
func DecodedViews(text string) iter.Seq2[string, func(int) int] {
	return func(yield func(string, func(int) int) bool) {
		for view := (sourceText{text: text}); ; {
			next, ok := view.unescape()
			if !ok || !yield(next.text, next.raw) {
				return
			}
			view = next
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
	if !strings.ContainsAny(s.text, `\%`) {
		return sourceText{}, false
	}
	matches := escape.FindAllStringIndex(s.text, -1)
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
