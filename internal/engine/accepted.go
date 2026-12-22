package engine

import (
	"context"
	"encoding/json"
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
// saved value is numeric-ambiguous: masking it could split a number, and
// leaving it would send the saved digits.
var ErrSpellingInNumber = errors.New("engine: saved spelling may be part of a number")

// withSpellings finds each other spelling the store accepted for a live
// value in msg.text: a spelling added later under the same handle, or a
// typed or numeric form. The catalog lists only originals. Each occurrence
// is a finding at its own span, masked with the handle that owns it, so
// nothing is registered for it.
//
// The text is decoded first, JSON escapes and percent triplets alike, and
// only the decoded neighbours of a spelling count; its raw span is replaced,
// keeping the escapes. A spelling that decodes to digits only is not this
// path's: it gets exactly what the catalog and #49's number path give it.
// Of the others, one whose edge digit has a neighbour a number can continue
// with is numeric-ambiguous: it refuses the text when msg.refuse is set,
// wherever it is. Any other spelling is masked like the original.
func (e *Engine) withSpellings(ctx context.Context, msg message) (message, error) {
	msg.owned, msg.spelled, msg.touching = make(map[vault.Span]string), nil, make(map[vault.Span]bool)
	text, raw := msg.text, (func(int) int)(nil)
	if strings.ContainsAny(msg.text, `\%`) {
		for view, offsets := range exitcheck.DecodedViews(msg.text) {
			text, raw = view, offsets
		}
	}
	found, err := e.v.ScanSpellings(ctx, text)
	if err != nil {
		return message{}, err
	}
	msg.own(text, raw, found)
	return msg, nil
}

// own adds the spellings found in text, msg.text fully decoded (raw maps
// its offsets back), as findings of their owners. A numeric-ambiguous span
// is recorded in msg.touching.
func (msg *message) own(text string, raw func(int) int, found []vault.Spelling) {
	units := exitcheck.JSONEscapeUnits(text)
	for i, s := range found {
		kind := msg.kinds[s.Handle]
		value := text[s.Start:s.End]
		// The catalog masks an original in every spelling itself, and a
		// digits-only spelling is left to it and to #49's number path.
		if kind == "" || msg.saved[value] != "" || digitsOnly(value) {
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
		if ambiguous(text, s.Start, s.End) && !within(found, i) {
			if !msg.refuse && continuesNumber(text, s.Start, s.End) {
				continue
			}
			msg.touching[span] = msg.refuse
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

// covers reports whether text[start:end] holds another accepted spelling
// this message masks.
func (msg message) covers(start, end int) bool {
	for span := range msg.owned {
		if start <= span.Start && span.End <= end {
			return true
		}
	}
	return false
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
// miss; one they cover keeps the catalog's handling. One they miss that is
// numeric-ambiguous fails with ErrSpellingInNumber.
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

// ambiguous reports whether a digit at either edge of text[start:end] has a
// neighbour a number can hold there: a sign, decimal point, digit or a
// digit's exponent before it; a decimal point, digit, exponent or sign
// after it.
func ambiguous(text string, start, end int) bool {
	before, size := utf8.DecodeLastRuneInString(text[:start])
	after, _ := utf8.DecodeRuneInString(text[end:])
	exponent := (before == 'e' || before == 'E') && start-size > 0 && isDigit(text[start-size-1])
	return isDigit(text[start]) && (exponent || strings.ContainsRune("0123456789-+.", before)) ||
		isDigit(text[end-1]) && strings.ContainsRune("0123456789.eE+-", after)
}

// continuesNumber reports whether a digit at either edge of text[start:end]
// runs on into a longer number: digits, a fraction or an exponent.
func continuesNumber(text string, start, end int) bool {
	return isDigit(text[start]) && numberBefore.MatchString(text[max(0, start-3):start]) ||
		isDigit(text[end-1]) && numberAfter.MatchString(text[end:min(len(text), end+3)])
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

func digitsOnly(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r < '0' || r > '9' })
}

// The JSON number bytes that can run on into a digit, at most three.
var (
	numberBefore = regexp.MustCompile(`(?:[0-9]|[0-9]\.|[0-9][eE][+-]?)$`)
	numberAfter  = regexp.MustCompile(`^(?:[0-9]|\.[0-9]|[eE][+-]?[0-9])`)
)
