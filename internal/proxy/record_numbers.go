package proxy

import (
	"encoding/json/jsontext"
	"errors"
	"io"
	"slices"
	"strings"

	"github.com/sleepycroc/igy/internal/token"
)

// The text path scans a record, and each string inside it, on its own with
// no detector seeing its numbers. Scanning the enclosing text has no such
// exclusion, so it can replace a saved number only a detector finds (a
// bare PHONE, CARD or RRN spelling) that the record's own scan leaves.
// main's record scan replaced it as well and refused the record the bare
// handle broke; these checks refuse it the same way.

// scanRecord scans one record of text on its own. No detector sees its
// numbers there, so a saved spelling only a detector finds (a bare PHONE,
// CARD or RRN alias) is missed; when scanning the whole text replaced it,
// main's record scan did too and refused the record its handle broke. That
// holds whatever else the record's own scan masks, so the record is checked
// first.
func (mask textMask) scanRecord(text, raw string, start, end int) (string, error) {
	record := text[start:end]
	if raw == text {
		return record, nil
	}
	if mask.lostSaved(record, text, raw) {
		before, after := recordRegion(text, raw, start, end)
		if strings.Count(after, record) < strings.Count(before, record) && mask.lostSaved(record, before, after) {
			return "", errWire
		}
	}
	return mask.scan(record)
}

// The enclosing scan replaces spans with handles; it never inserts line
// breaks. Compare just the lines containing this record. If a replacement
// consumed a line boundary, alignment is ambiguous: keep the refusal.
func recordRegion(text, raw string, start, end int) (string, string) {
	breaks := func(s string) int { return strings.Count(s, "\n") + strings.Count(s, "\r") }
	if breaks(text) != breaks(raw) {
		return text, raw
	}
	left := strings.LastIndexAny(text[:start], "\r\n") + 1
	right := len(text)
	if i := strings.IndexAny(text[end:], "\r\n"); i >= 0 {
		right = end + i
	}
	for range breaks(text[:left]) {
		raw = raw[strings.IndexAny(raw, "\r\n")+1:]
	}
	for range breaks(text[right:]) {
		raw = raw[:strings.LastIndexAny(raw, "\r\n")]
	}
	return text[left:right], raw
}

// lostSaved reports whether a saved number literal of doc (at any depth;
// a standalone quoted record is its decoded content) occurs fewer times in
// after than in before, outside handles: a scan replaced it. Handles are
// skipped so their random ids never count as an occurrence.
func (mask textMask) lostSaved(doc, before, after string) bool {
	return slices.ContainsFunc(recordNumbers(doc), func(n string) bool {
		return mask.saved(n) && countOutsideHandles(after, n) < countOutsideHandles(before, n)
	})
}

// recordNumbers lists the number literals of a record at every depth. A
// record the strict decoder rejects (an unpaired surrogate escape, say) is
// read the way decodeRecord recognised it; text that cannot be decoded at
// all holds no number to lose, so it is never refused for that alone.
func recordNumbers(doc string) []string {
	if strings.HasPrefix(doc, `"`) {
		content, err := jsontext.AppendUnquote(nil, doc)
		if err != nil {
			return tolerantNumbers(doc)
		}
		doc = string(content)
	}
	if isDocument(doc) {
		if _, numbers, err := documentParts(doc); err == nil {
			return numbers
		}
	}
	if body := strings.TrimLeft(doc, jsonSpace); body == "" || (body[0] != '{' && body[0] != '[') {
		return nil
	}
	return tolerantNumbers(doc)
}

// tolerantNumbers reads doc only when all of it is one JSON value; text
// that merely starts like one ("[42] and more") is prose, as on f7a8f05.
// Every occurrence counts: a member shadowed by a repeated name, and a
// string holding an invalid escape (an unpaired surrogate, say).
func tolerantNumbers(doc string) []string {
	dec := jsontext.NewDecoder(strings.NewReader(doc), duplicates, jsontext.AllowInvalidUTF8(true))
	var numbers []string
	for {
		var err error
		switch dec.PeekKind() {
		case jsontext.KindNumber:
			var raw jsontext.Value
			raw, err = dec.ReadValue()
			numbers = append(numbers, string(raw))
		case jsontext.KindString:
			var tok jsontext.Token
			tok, err = dec.ReadToken()
			if body := strings.TrimLeft(tok.String(), jsonSpace); body != "" && (body[0] == '{' || body[0] == '[') {
				numbers = append(numbers, tolerantNumbers(tok.String())...)
			}
		case jsontext.KindInvalid, jsontext.KindNull, jsontext.KindFalse, jsontext.KindTrue,
			jsontext.KindBeginObject, jsontext.KindEndObject, jsontext.KindBeginArray, jsontext.KindEndArray:
			_, err = dec.ReadToken()
		}
		if err != nil {
			return nil
		}
		if dec.StackDepth() == 0 {
			if _, err = dec.ReadToken(); !errors.Is(err, io.EOF) {
				return nil
			}
			return numbers
		}
	}
}

func countOutsideHandles(s, n string) int {
	count, at := 0, 0
	for _, span := range token.Scan(s) {
		count += strings.Count(s[at:span.Start], n)
		at = span.End
	}
	return count + strings.Count(s[at:], n)
}

// lostInStrings applies lostSaved to every string the child walk left
// alone (masked equals value) but the record's scan changed (scanned),
// member by member.
func (mask textMask) lostInStrings(value, masked, scanned any) bool {
	switch v := value.(type) {
	case string:
		s, ok := scanned.(string)
		return ok && masked == v && s != v && mask.lostSaved(v, v, s)
	case []any:
		return mask.lostInList(v, masked, scanned)
	case object:
		return mask.lostInObject(v, masked, scanned)
	}
	return false
}

func (mask textMask) lostInList(v []any, masked, scanned any) bool {
	m, mok := masked.([]any)
	s, sok := scanned.([]any)
	if !mok || !sok || len(m) != len(v) || len(s) != len(v) {
		return false
	}
	for i := range v {
		if mask.lostInStrings(v[i], m[i], s[i]) {
			return true
		}
	}
	return false
}

func (mask textMask) lostInObject(v object, masked, scanned any) bool {
	m, mok := masked.(object)
	s, sok := scanned.(object)
	if !mok || !sok {
		return false
	}
	for key, item := range v {
		if mask.lostInStrings(item, m[key], s[key]) {
			return true
		}
	}
	return false
}
