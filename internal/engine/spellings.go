package engine

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// JSONSpellings returns unique JSON string contents, without the enclosing
// quotes. The literal value is included when it is itself a JSON spelling.
// Callers can match these directly in partial records or encode another layer.
func JSONSpellings(value string) ([]string, error) {
	var forms []string
	add := func(text string) {
		if text != "" && !slices.Contains(forms, text) {
			forms = append(forms, text)
		}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, html := range []bool{true, false} {
		buf.Reset()
		enc.SetEscapeHTML(html)
		if err := enc.Encode(value); err != nil {
			return nil, fmt.Errorf("encode registered value: %w", err)
		}
		// Encode appends a newline after the closing quote.
		content := buf.String()[1 : buf.Len()-2]
		add(content)
		add(strings.ReplaceAll(content, "/", `\/`))
	}
	for _, format := range []string{`\u%04x`, `\u%04X`} {
		add(unicodeSpelling(value, format))
	}
	return forms, nil
}

func unicodeSpelling(value, format string) string {
	var out []byte
	for _, r := range value {
		if r >= ' ' && r < utf8.RuneSelf && !strings.ContainsRune(`"\/&<>=`, r) {
			out = append(out, byte(r))
			continue
		}
		for _, unit := range utf16.AppendRune(nil, r) {
			out = fmt.Appendf(out, format, unit)
		}
	}
	return string(out)
}
