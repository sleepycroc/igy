package proxy

import (
	"encoding/json/jsontext"
	"slices"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/sleepycroc/igy/internal/vault"
)

// A numeric document is a string whose whole content is a JSON object or
// array holding a number token, directly or in a string member that is such
// a document itself. Its strings are masked token by token from the
// request's own bytes (pass 1); its numbers are matched only after every
// string of the request is masked (pass 2). Unchanged bytes are never
// re-encoded, and igy inserts no bytes of its own for any check to read.

// Shadowed members still carry data: a document with repeated names is
// walked like any other, never left to raw text scanning.
var duplicates = jsontext.AllowDuplicateNames(true)

// An edit replaces source bytes [start,end) with text.
type edit struct {
	text       string
	start, end int
}

type scalar struct {
	raw        string
	start, end int
	kind       jsontext.Kind
}

func isDocument(s string) bool {
	body := strings.TrimLeft(s, " \t\r\n")
	return body != "" && (body[0] == '{' || body[0] == '[') && jsontext.Value(s).IsValid(duplicates)
}

// numberSpans lists the number tokens of a document at every depth, the
// spans where nothing new is ever detected. Other text has none.
func numberSpans(s string) []vault.Span {
	if !isDocument(s) {
		return nil
	}
	numbers, err := numberEdits(s, func(string) (string, error) { return "-", nil })
	if err != nil {
		return nil
	}
	spans := make([]vault.Span, len(numbers))
	for i, n := range numbers {
		spans[i] = vault.Span{Start: n.start, End: n.end}
	}
	slices.SortFunc(spans, func(a, b vault.Span) int { return a.Start - b.Start })
	return spans
}

func numericDocument(s string) bool {
	if !isDocument(s) {
		return false
	}
	values, err := scalarsOf(s)
	if err != nil {
		return false
	}
	for _, v := range values {
		switch v.kind {
		case jsontext.KindNumber:
			return true
		case jsontext.KindString:
			content, unquoteErr := jsontext.AppendUnquote(nil, v.raw)
			if unquoteErr == nil && numericDocument(string(content)) {
				return true
			}
		case jsontext.KindInvalid, jsontext.KindNull, jsontext.KindFalse, jsontext.KindTrue,
			jsontext.KindBeginObject, jsontext.KindEndObject, jsontext.KindBeginArray, jsontext.KindEndArray:
		}
	}
	return false
}

// documentParts splits a numeric document into its decoded strings and its
// number literals, nested documents included; other text is one string.
func documentParts(s string) (texts, numbers []string, err error) {
	if !numericDocument(s) {
		return []string{s}, nil, nil
	}
	values, err := scalarsOf(s)
	if err != nil {
		return nil, nil, err
	}
	for _, v := range values {
		switch v.kind {
		case jsontext.KindNumber:
			numbers = append(numbers, v.raw)
		case jsontext.KindString:
			content, unquoteErr := jsontext.AppendUnquote(nil, v.raw)
			if unquoteErr != nil {
				return nil, nil, errWire
			}
			moreTexts, moreNumbers, partErr := documentParts(string(content))
			if partErr != nil {
				return nil, nil, partErr
			}
			texts, numbers = append(texts, moreTexts...), append(numbers, moreNumbers...)
		case jsontext.KindInvalid, jsontext.KindNull, jsontext.KindFalse, jsontext.KindTrue,
			jsontext.KindBeginObject, jsontext.KindEndObject, jsontext.KindBeginArray, jsontext.KindEndArray:
		}
	}
	return texts, numbers, nil
}

// scalarsOf lists every number, string, name and literal of a valid
// document with its source range.
func scalarsOf(doc string) ([]scalar, error) {
	dec := jsontext.NewDecoder(strings.NewReader(doc), duplicates)
	var values []scalar
	for {
		switch kind := dec.PeekKind(); kind {
		case jsontext.KindInvalid:
			return values, nil
		case jsontext.KindNumber, jsontext.KindString, jsontext.KindNull, jsontext.KindFalse, jsontext.KindTrue:
			raw, err := dec.ReadValue()
			if err != nil {
				return nil, errWire
			}
			end := int(dec.InputOffset())
			values = append(values, scalar{string(raw), end - len(raw), end, kind})
		case jsontext.KindBeginObject, jsontext.KindEndObject, jsontext.KindBeginArray, jsontext.KindEndArray:
			if _, err := dec.ReadToken(); err != nil {
				return nil, errWire
			}
		}
	}
}

// within maps edits made to a string token's decoded content back onto the
// token's source at offset base, through the offsets unquote returned,
// escaping each replacement once more. Every other source byte, including
// its escape spelling, is kept.
func within(base int, offsets []int, edits []edit) ([]edit, error) {
	mapped := make([]edit, len(edits))
	for i, e := range edits {
		quoted, err := quote(e.text)
		if err != nil {
			return nil, err
		}
		mapped[i] = edit{quoted[1 : len(quoted)-1], base + offsets[e.start], base + offsets[e.end]}
	}
	return mapped, nil
}

// unquote decodes a JSON string token and maps every decoded byte offset,
// plus the end, to the source offset of the unit it came from.
func unquote(raw string) (string, []int, error) {
	content, err := jsontext.AppendUnquote(nil, raw)
	if err != nil {
		return "", nil, errWire
	}
	offsets := make([]int, 0, len(content)+1)
	for i := 1; i < len(raw)-1; {
		start, size := i, 1
		switch {
		case raw[i] != '\\':
			_, size = utf8.DecodeRuneInString(raw[i:])
			i += size
		case raw[i+1] != 'u':
			i += 2
		default:
			r, next := escapedRune(raw, i)
			size, i = utf8.RuneLen(r), next
		}
		for range size {
			offsets = append(offsets, start)
		}
	}
	offsets = append(offsets, len(raw)-1)
	if len(offsets) != len(content)+1 {
		return "", nil, errWire
	}
	return string(content), offsets, nil
}

// escapedRune decodes \uXXXX at i, joining a surrogate pair; an unpaired
// surrogate decodes to U+FFFD as in the decoder.
func escapedRune(raw string, i int) (rune, int) {
	r := hexRune(raw[i+2 : i+6])
	i += 6
	if !utf16.IsSurrogate(r) {
		return r, i
	}
	if i+6 <= len(raw) && raw[i] == '\\' && raw[i+1] == 'u' {
		if pair := utf16.DecodeRune(r, hexRune(raw[i+2:i+6])); pair != utf8.RuneError {
			return pair, i + 6
		}
	}
	return utf8.RuneError, i
}

func hexRune(h string) rune {
	var r rune
	for _, c := range h {
		switch {
		case c >= '0' && c <= '9':
			r = r*16 + c - '0'
		case c >= 'a' && c <= 'f':
			r = r*16 + c - 'a' + 10
		case c >= 'A' && c <= 'F':
			r = r*16 + c - 'A' + 10
		default:
			return utf8.RuneError
		}
	}
	return r
}

func quote(s string) (string, error) {
	quoted, err := jsontext.AppendQuote(nil, s)
	if err != nil {
		return "", errWire
	}
	return string(quoted), nil
}

func apply(s string, edits []edit) string {
	var out strings.Builder
	copied := 0
	for _, e := range edits {
		_, _ = out.WriteString(s[copied:e.start])
		_, _ = out.WriteString(e.text)
		copied = e.end
	}
	_, _ = out.WriteString(s[copied:])
	return out.String()
}
