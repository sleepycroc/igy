package engine

import (
	"encoding/json/jsontext"
	"errors"
	"net/url"
	"strings"

	"github.com/sleepycroc/igy/internal/exitcheck"
)

// ErrSpellingBreaksDocument refuses a text where masking another accepted
// spelling would change the structure of JSON in it.
var ErrSpellingBreaksDocument = errors.New("engine: masking a saved spelling would change a JSON document")

// keepsDocuments reports whether masked keeps every JSON value of text, as
// raw bytes and fully decoded: the same nesting, names, token kinds and
// byte-identical numbers and literals, recursively through every string
// that holds JSON itself (escaped or percent-encoded), and every member a
// repeated name shadows. Only string contents may differ. Text too costly
// to read fails.
func keepsDocuments(text, masked string) bool {
	budget := 64*(len(text)+len(masked)) + 1<<16
	same := documents(text, &budget) == documents(masked, &budget)
	if same && (strings.ContainsAny(text, `\%`) || strings.ContainsAny(masked, `\%`)) {
		same = documents(decoded(text), &budget) == documents(decoded(masked), &budget)
	}
	return same && budget >= 0
}

func decoded(text string) string {
	for view := range exitcheck.DecodedViews(text) {
		text = view
	}
	return text
}

// documents lists, in order, the skeleton of each JSON value found in text:
// from each opening bracket, brace or quote, the longest value that reads.
func documents(text string, budget *int) string {
	var found []string
	for p := 0; p < len(text) && *budget >= 0; p++ {
		if !strings.ContainsRune(`{["`, rune(text[p])) {
			continue
		}
		dec := newDocumentDecoder(text[p:])
		if _, err := dec.ReadValue(); err != nil {
			*budget -= int(dec.InputOffset()) + 1
			continue
		}
		end := p + int(dec.InputOffset())
		*budget -= end - p
		found = append(found, skeleton(text[p:end], budget))
		p = end - 1
	}
	return strings.Join(found, "|")
}

// skeleton is one value's token kinds, names, numbers and literals; a
// string or name contributes the documents its content holds.
func skeleton(value string, budget *int) string {
	var parts []string
	dec := newDocumentDecoder(value)
	for *budget >= 0 {
		if dec.PeekKind() == jsontext.KindNumber {
			raw, err := dec.ReadValue()
			if err != nil {
				return strings.Join(append(parts, "!"), " ")
			}
			parts = append(parts, "n"+string(raw))
			continue
		}
		tok, err := dec.ReadToken()
		if err != nil {
			break
		}
		part := string(tok.Kind())
		if tok.Kind() == jsontext.KindString {
			content := tok.String()
			*budget -= len(content)
			part += "(" + documents(content, budget)
			unescaped, unescapeErr := url.QueryUnescape(content)
			if unescapeErr == nil && strings.Contains(content, "%") {
				part += "%" + documents(unescaped, budget)
			}
			part += ")"
		}
		parts = append(parts, part)
	}
	return strings.Join(parts, " ")
}

func newDocumentDecoder(text string) *jsontext.Decoder {
	return jsontext.NewDecoder(strings.NewReader(text),
		jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))
}
