package detect

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/sleepycroc/igy/internal/exitcheck"
)

var (
	credentialTemplate = regexp.MustCompile(`(?i)` + exitcheck.Template)
	percentUnit        = regexp.MustCompile(`%[[:xdigit:]]{2}`)
)

// Registered matches can hide either edge of a later placeholder. Require
// three shared bytes at a boundary; containment has no minimum length.
func overlapsLiteral(value, literal string) bool {
	if strings.Contains(literal, value) || strings.Contains(value, literal) {
		return true
	}
	for n := 3; n < min(len(value), len(literal)); n++ {
		if strings.HasSuffix(value, literal[:n]) || strings.HasPrefix(value, literal[len(literal)-n:]) {
			return true
		}
	}
	return false
}

// A complete JSON string can be a callable name, ID or enum. Unlike an
// object key, it vetoes only exact copies outside credential positions.
func (s ContextScope) checkWholeValue(name, value string) {
	if _, candidate := s.candidates[value]; candidate && !memberName.MatchString(name) {
		s.candidates[value] = true
	}
}

func (s ContextScope) checkField(name, raw, value string) {
	switch name {
	case "role", "model", "type":
		s.reserved[value] = struct{}{}
	}
	s.Check(value)
	if raw == value {
		return
	}
	s.checkView(raw, collisionView{text: raw, raw: raw})
	// The HTTP carrier escapes the credential itself (e.g. a quoted
	// argument). Only an escaped copy outside its own site is a conflict.
	for decoded, source := range exitcheck.DecodedViews(raw) {
		if decoded == value {
			s.checkView(value, collisionView{text: decoded, raw: raw, source: source})
		}
		break
	}
}

// Check runs after discovery and before registration. A registered value
// matches substrings and decoded aliases, even outside credential positions.
// Keep only the verdict per candidate, not the entire transcript.
func (s ContextScope) Check(text string) {
	if len(s.candidates) == 0 {
		return
	}
	// Revisit JSON after all candidates are known, rather than retaining
	// every string from a streamed transcript. This is inside the carrier.
	if strings.Contains(text, `"`) {
		s.mode = discoverValues
		s.records(text, nil)
	}
	s.checkView(text, collisionView{text: text, raw: text})
	if strings.ContainsAny(text, `\%`) {
		for view, source := range exitcheck.DecodedViews(text) {
			s.checkView(text, collisionView{text: view, raw: text, source: source})
		}
	}
}

func (s ContextScope) protectLiterals(view string) {
	// The hex digits are not a standalone copy: replacing them would
	// leave a dangling percent sign. A literal whole triplet is distinct.
	for _, unit := range percentUnit.FindAllString(view, -1) {
		s.reserved[unit[1:]] = struct{}{}
	}
	// A whole word can still be part of a protected template or policy.
	for _, template := range credentialTemplate.FindAllString(view, -1) {
		s.reserved[template] = struct{}{}
	}
	for _, m := range member.FindAllStringSubmatchIndex(view, -1) {
		tail := strings.TrimLeft(view[m[1]:], " \t")
		if passwordKey(view[m[2]:m[3]]) && policy.MatchString(tail) {
			s.reserved[beforeDelimiter(tail, "\r\n")] = struct{}{}
		}
	}
}

type collisionView struct {
	source    func(int) int
	units     map[int]exitcheck.EscapeUnit
	text, raw string
}

func (s ContextScope) checkView(input string, view collisionView) {
	s.protectLiterals(view.text)
	if strings.Contains(view.text, `\`) {
		view.units = exitcheck.JSONEscapeUnits(view.text)
	}
	var sites []ContextValue
	ownSite := func(start int, value string) bool {
		if sites == nil {
			sites = NewContextScope().Values(input, Options{})
		}
		return credentialAt(sites, start, value)
	}
	for value, blocked := range s.candidates {
		if !blocked && view.collides(value, input, ownSite) {
			s.candidates[value] = true
		}
	}
}

func (v collisionView) collides(value, input string, ownSite func(int, string) bool) bool {
	for pos := 0; pos < len(v.text); {
		at := strings.Index(v.text[pos:], value)
		if at < 0 {
			break
		}
		start := pos + at
		end := start + len(value)
		pos = start + 1
		_, insideStart := v.units[start]
		_, insideEnd := v.units[end]
		encoded := v.source != nil && v.raw[v.source(start):v.source(end)] != value
		if !encoded && !insideStart && !insideEnd && !InsideWord(v.text, start, end) {
			continue
		}
		// Keep a credential's own span, including attached Korean endings.
		if v.source != nil && input == v.raw {
			start = v.source(start)
		}
		if !ownSite(start, value) {
			return true
		}
	}
	return false
}

// InsideWord reports whether a letter, number or underscore touches the span.
func InsideWord(text string, start, end int) bool {
	left, _ := utf8.DecodeLastRuneInString(text[:start])
	right, _ := utf8.DecodeRuneInString(text[end:])
	return wordRune(left) || wordRune(right)
}

func wordRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsNumber(r) || r == '_'
}

func credentialAt(sites []ContextValue, start int, value string) bool {
	for _, hit := range sites {
		if hit.Start == start && hit.Value == value {
			return true
		}
	}
	return false
}
