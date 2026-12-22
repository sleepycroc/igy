package engine

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/vault"
)

// ErrSpellingInNumber refuses a text where another accepted spelling of a
// saved value touches a number in a JSON document: masking it could split
// that number, and leaving it would send the saved digits.
var ErrSpellingInNumber = errors.New("engine: saved spelling touches a number in a JSON document")

// withSpellings finds each other spelling the store accepted for a live
// value in msg.text: a spelling added later under the same handle, or a
// typed or numeric form. The catalog lists only originals. Each occurrence
// is a finding at its own span, masked with the handle that owns it, so
// nothing is registered for it.
//
// Every decision is made on decoded text: when msg.text decodes (a JSON
// escape or a percent triplet), each decoded view decides and the raw span
// is replaced, keeping its escapes. A spelling is masked where the catalog
// would mask an original, except next to a character a JSON number token
// can hold: inside a JSON document that refuses the text when msg.refuse
// is set, and elsewhere a spelling that runs on into a longer number stays.
func (e *Engine) withSpellings(ctx context.Context, msg message) (message, error) {
	msg.owned, msg.spelled, msg.touching = make(map[vault.Span]string), nil, make(map[vault.Span]bool)
	type view struct {
		raw  func(int) int
		text string
	}
	var views []view
	if strings.ContainsAny(msg.text, `\%`) {
		for text, raw := range exitcheck.DecodedViews(msg.text) {
			views = append(views, view{raw: raw, text: text})
		}
	}
	if len(views) == 0 {
		views = []view{{text: msg.text}}
	}
	held := make(map[vault.Span]bool)
	for _, v := range views {
		found, err := e.v.ScanSpellings(ctx, v.text)
		if err != nil {
			return message{}, err
		}
		msg.own(v.text, v.raw, found, held)
	}
	msg.spelled = slices.DeleteFunc(msg.spelled, func(f detect.Finding) bool {
		span := vault.Span{Start: f.Start, End: f.End}
		if held[span] {
			delete(msg.owned, span)
		}
		return held[span]
	})
	return msg, nil
}

// own adds the spellings found in text, msg.text itself or one of its
// decoded views (raw maps its offsets back), as findings of their owners.
// A span any view holds back is recorded in held; one touching a number in
// a JSON document, in msg.touching.
func (msg *message) own(text string, raw func(int) int, found []vault.Spelling, held map[vault.Span]bool) {
	units := exitcheck.JSONEscapeUnits(text)
	for i, s := range found {
		kind := msg.kinds[s.Handle]
		value := text[s.Start:s.End]
		// The catalog masks an original in every spelling itself.
		if kind == "" || msg.saved[value] != "" {
			continue
		}
		f := detect.Finding{Type: kind, Start: s.Start, End: s.End, Registered: true}
		if !fitEscapes(&f, units, raw != nil) {
			continue
		}
		if raw != nil {
			f.Start, f.End = raw(f.Start), raw(f.End)
		}
		span := vault.Span{Start: f.Start, End: f.End}
		// A neighbour inside a longer spelling found here is that spelling's.
		if touchesNumber(text, s.Start, s.End) && !within(found, i) {
			switch {
			case msg.refuse && inDocument(text, s.Start, s.End):
				msg.touching[span] = true
			case continuesNumber(text, s.Start, s.End):
				held[span] = true
				continue
			}
		}
		_, seen := msg.owned[span]
		if seen || raw != nil && !json.Valid([]byte(`"`+msg.text[f.Start:f.End]+`"`)) {
			continue
		}
		if msg.text[f.Start:f.End] != value {
			msg.encoded[span] = value
		}
		msg.owned[span] = s.Handle
		msg.spelled = append(msg.spelled, f)
	}
}

// within reports whether found[i] lies inside another, longer spelling.
func within(found []vault.Spelling, i int) bool {
	s := found[i]
	return slices.ContainsFunc(found, func(o vault.Spelling) bool {
		return o.Start <= s.Start && s.End <= o.End && o.End-o.Start > s.End-s.Start
	})
}

// findings is the catalog's candidates plus the other spellings they miss.
func (msg message) findings() ([]detect.Finding, error) {
	found, err := msg.candidates()
	if err != nil {
		return nil, err
	}
	return msg.unowned(found)
}

// unowned appends to found each other spelling the catalog's own matches
// miss; one they cover keeps the catalog's handling. One they miss that
// touches a number in a JSON document fails with ErrSpellingInNumber.
func (msg message) unowned(found []detect.Finding) ([]detect.Finding, error) {
	for _, f := range msg.spelled {
		span := vault.Span{Start: f.Start, End: f.End}
		if slices.ContainsFunc(found, func(c detect.Finding) bool {
			return c.Registered && c.Start == f.Start && c.End == f.End
		}) {
			delete(msg.owned, span)
			continue
		}
		if msg.touching[span] {
			return nil, ErrSpellingInNumber
		}
		found = append(found, f)
	}
	return found, nil
}

// touchesNumber reports whether a digit at either edge of text[start:end]
// sits next to a character a JSON number token can hold there.
func touchesNumber(text string, start, end int) bool {
	before, _ := utf8.DecodeLastRuneInString(text[:start])
	after, _ := utf8.DecodeRuneInString(text[end:])
	return isDigit(text[start]) && strings.ContainsRune("0123456789-+.eE", before) ||
		isDigit(text[end-1]) && strings.ContainsRune("0123456789.eE", after)
}

// continuesNumber reports whether a digit at either edge of text[start:end]
// runs on into a longer number: digits, a fraction or an exponent. A sign
// in prose is not part of it.
func continuesNumber(text string, start, end int) bool {
	return isDigit(text[start]) && numberBefore.MatchString(text[max(0, start-3):start]) ||
		isDigit(text[end-1]) && numberAfter.MatchString(text[end:min(len(text), end+3)])
}

// inDocument reports whether text[start:end] lies inside a JSON array or
// object, the innermost first; names may repeat and escapes may be invalid.
func inDocument(text string, start, end int) bool {
	tried := 0
	for p := start - 1; p >= 0 && tried < maxEnclosing; p-- {
		if text[p] != '[' && text[p] != '{' {
			continue
		}
		tried++
		dec := jsontext.NewDecoder(strings.NewReader(text[p:]),
			jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))
		if _, err := dec.ReadValue(); err == nil && p+int(dec.InputOffset()) >= end {
			return true
		}
	}
	return false
}

// maxEnclosing bounds the opening brackets tried for one spelling.
const maxEnclosing = 64

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

// The JSON number bytes that can run on into a digit, at most three.
var (
	numberBefore = regexp.MustCompile(`(?:[0-9]|[0-9]\.|[0-9][eE][+-]?)$`)
	numberAfter  = regexp.MustCompile(`^(?:[0-9]|\.[0-9]|[eE][+-]?[0-9])`)
)
