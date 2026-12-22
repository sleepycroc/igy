package proxy

import (
	"slices"
	"strings"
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
// main's record scan did too and refused the record its handle broke.
func (mask textMask) scanRecord(text, raw, record string) (string, error) {
	if raw == text {
		return record, nil
	}
	scanned, err := mask.scan(record)
	if err != nil || scanned != record {
		return scanned, err
	}
	if mask.lostSaved(record, text, raw) {
		return "", errWire
	}
	return record, nil
}

// lostSaved reports whether a saved number literal of doc (at any depth)
// occurs fewer times in after than in before: a scan replaced it.
func (mask textMask) lostSaved(doc, before, after string) bool {
	_, numbers, err := documentParts(doc)
	return err != nil || slices.ContainsFunc(numbers, func(n string) bool {
		return mask.saved(n) && strings.Count(after, n) < strings.Count(before, n)
	})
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
