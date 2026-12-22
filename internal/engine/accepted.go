package engine

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/vault"
)

// withSpellings finds each other spelling the store accepted for a live
// value in msg.text, raw or in a decoded view: a spelling added later
// under the same handle, or a typed or numeric form. The catalog lists only
// originals. Each occurrence is a finding at its own span, masked with the
// handle that owns it, so nothing is registered for it; one that continues
// a longer number or word is not that spelling and stays as it is.
func (e *Engine) withSpellings(ctx context.Context, msg message) (message, error) {
	msg.owned, msg.spelled = make(map[vault.Span]string), nil
	find := func(text string, raw func(int) int) error {
		found, err := e.v.ScanSpellings(ctx, text)
		if err == nil && len(found) > 0 {
			msg.own(text, raw, found)
		}
		return err
	}
	if err := find(msg.text, nil); err != nil {
		return message{}, err
	}
	if strings.ContainsAny(msg.text, `\%`) {
		for text, raw := range exitcheck.DecodedViews(msg.text) {
			if err := find(text, raw); err != nil {
				return message{}, err
			}
		}
	}
	return msg, nil
}

// own adds the spellings found in text, msg.text itself or one of its
// decoded views (raw maps its offsets back), as findings of their owners.
func (msg *message) own(text string, raw func(int) int, found []vault.Spelling) {
	units := exitcheck.JSONEscapeUnits(text)
	for _, s := range found {
		kind := msg.kinds[s.Handle]
		value := text[s.Start:s.End]
		f := detect.Finding{Type: kind, Start: s.Start, End: s.End, Registered: true}
		// The catalog masks an original in every spelling itself.
		if kind == "" || msg.saved[value] != "" || !bounded(text, s.Start, s.End) {
			continue
		}
		if !fitEscapes(&f, units, raw != nil) {
			continue
		}
		if raw != nil {
			f.Start, f.End = raw(f.Start), raw(f.End)
			if spelling := msg.text[f.Start:f.End]; spelling == value || !json.Valid([]byte(`"`+spelling+`"`)) {
				continue
			}
		}
		span := vault.Span{Start: f.Start, End: f.End}
		if _, seen := msg.owned[span]; seen {
			continue
		}
		if msg.text[f.Start:f.End] != value {
			msg.encoded[span] = value
		}
		msg.owned[span] = s.Handle
		msg.spelled = append(msg.spelled, f)
	}
}

// unowned appends to found each other spelling the catalog's own matches
// miss; one they cover keeps the catalog's handling.
func (msg message) unowned(found []detect.Finding) []detect.Finding {
	for _, f := range msg.spelled {
		span := vault.Span{Start: f.Start, End: f.End}
		if slices.ContainsFunc(found, func(c detect.Finding) bool {
			return c.Registered && c.Start == f.Start && c.End == f.End
		}) {
			delete(msg.owned, span)
			continue
		}
		found = append(found, f)
	}
	return found
}

// bounded reports whether text[start:end] is a whole token: a letter or
// digit at either edge does not continue into another, a number does not
// continue across a decimal point, and a leading digit is not the tail of
// a signed number.
func bounded(text string, start, end int) bool {
	first, _ := utf8.DecodeRuneInString(text[start:])
	last, _ := utf8.DecodeLastRuneInString(text[:end])
	before, size := utf8.DecodeLastRuneInString(text[:start])
	after, _ := utf8.DecodeRuneInString(text[end:])
	ahead, _ := utf8.DecodeLastRuneInString(text[:start-size])
	beyond := byte(0)
	if end+1 < len(text) {
		beyond = text[end+1]
	}
	switch {
	case word(first) && word(before), word(last) && word(after):
		return false
	case unicode.IsDigit(first) && before == '.' && unicode.IsDigit(ahead):
		return false
	case unicode.IsDigit(first) && before == '-' && !word(ahead):
		return false
	case unicode.IsDigit(last) && after == '.' && beyond >= '0' && beyond <= '9':
		return false
	}
	return true
}

func word(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r)
}
