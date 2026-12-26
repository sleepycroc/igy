package exitcheck

import (
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"slices"
	"strings"
	"unicode/utf8"
)

// A PW is stored as the decoded value. Reapply the enclosing JSON
// string layers only at the substitution site, after policy checks.
func quotedAt(leaves []JSONString, pos int, value string) (string, error) {
	i, _ := slices.BinarySearchFunc(leaves, pos+1, func(v JSONString, p int) int {
		return v.raw(len(v.text)) - p
	})
	if i < len(leaves) && leaves[i].raw(0) <= pos {
		for range leaves[i].Depth {
			quoted, err := jsontext.AppendQuote(nil, value)
			if err != nil {
				return "", err
			}
			value = string(quoted[1 : len(quoted)-1])
		}
	}
	return value, nil
}

// JSONString is a decoded leaf, not a member name. Its byte offsets refer
// to the outer input even when several enclosing strings were decoded.
type JSONString struct {
	scalars map[string]bool
	Name    string
	sourceText
	Depth int
}

// Text returns the decoded content without its surrounding quotes.
func (v JSONString) Text() string { return v.text }

// Collides reports a bare scalar in this document with the same spelling.
func (v JSONString) Collides(value string) bool { return v.scalars[value] }

// Range maps only whole decoded runes and escape units. A boundary inside
// an escape is not a request to expand the finding to a larger credential.
func (v JSONString) Range(start, end int) (int, int, bool) {
	if start < 0 || end <= start || end > len(v.text) ||
		!utf8.RuneStart(v.text[start]) || end < len(v.text) && !utf8.RuneStart(v.text[end]) {
		return 0, 0, false
	}
	return v.raw(start), v.raw(end), true
}

// TextViews separates plain text from complete JSON records. Even inline
// documents retain duplicate names, order and original byte offsets.
func TextViews(text string) []JSONString {
	var leaves []JSONString
	source := sourceText{text: text}
	if source.document(&leaves, make(map[string]bool), 0) {
		return leaves
	}
	plain := func(start, end int) {
		if start >= end {
			return
		}
		field := sourceText{text: text[start:end], base: start}
		if strings.Contains(field.text, `\"`) {
			if decoded, ok := field.decode(jsonOnly); ok {
				field = decoded
			}
		}
		leaves = append(leaves, JSONString{sourceText: field})
	}
	at, budget := 0, 4*len(text)
	for pos := 0; pos < len(text); {
		next := strings.IndexAny(text[pos:], "[{")
		if next < 0 {
			break
		}
		start := pos + next
		pos = start + 1
		var raw json.RawMessage
		dec := json.NewDecoder(strings.NewReader(text[start:]))
		if err := dec.Decode(&raw); err != nil {
			var syntax *json.SyntaxError
			if !errors.As(err, &syntax) {
				break
			}
			budget -= int(syntax.Offset)
			if budget <= 0 {
				break
			}
			continue
		}
		record := sourceText{text: text[start : start+len(raw)], base: start}
		var fields []JSONString
		if !record.document(&fields, make(map[string]bool), 0) {
			continue
		}
		plain(at, start)
		leaves = append(leaves, fields...)
		pos = start + len(raw)
		at = pos
	}
	plain(at, len(text))
	return leaves
}

func (s sourceText) document(leaves *[]JSONString, scalars map[string]bool, depth int) bool {
	body := strings.TrimLeft(s.text, " \t\r\n")
	if body == "" || !strings.ContainsAny(body[:1], `[{"`) {
		return false
	}
	duplicates := jsontext.AllowDuplicateNames(true)
	if !jsontext.Value(s.text).IsValid(duplicates) {
		return false
	}
	dec := jsontext.NewDecoder(strings.NewReader(s.text), duplicates)
	name := ""
	for {
		kind := dec.PeekKind()
		switch kind {
		case jsontext.KindInvalid:
			return true
		case jsontext.KindBeginObject, jsontext.KindBeginArray, jsontext.KindEndObject, jsontext.KindEndArray:
			if _, err := dec.ReadToken(); err != nil {
				return false
			}
			name = ""
			continue
		case jsontext.KindNull, jsontext.KindTrue, jsontext.KindFalse, jsontext.KindNumber, jsontext.KindString:
		}
		raw, err := dec.ReadValue()
		if err != nil {
			return false
		}
		if kind != jsontext.KindString {
			scalars[string(raw)] = true
			name = ""
			continue
		}
		end := int(dec.InputOffset())
		child := s.stringContent(end-len(raw)+1, end-1)
		if strings.HasPrefix(strings.TrimLeft(s.text[end:], " \t\r\n"), ":") {
			name = child.text
			continue
		}
		before := len(*leaves)
		nested := child.document(leaves, scalars, depth+1)
		if !nested || len(*leaves) == before && strings.HasPrefix(child.text, "[") {
			*leaves = append(*leaves, JSONString{scalars, name, child, depth + 1})
		}
		name = ""
	}
}

func (s sourceText) stringContent(start, end int) sourceText {
	child := sourceText{text: s.text[start:end], base: s.raw(start)}
	if s.offsets != nil {
		child.offsets = s.offsets[start : end+1]
	}
	if decoded, ok := child.decode(jsonOnly); ok {
		return decoded
	}
	return child
}
