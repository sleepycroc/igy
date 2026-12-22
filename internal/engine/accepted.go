package engine

import (
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/vault"
)

// withSpellings finds each other spelling the store accepted for a live
// value in msg.text, raw or in a decoded view: a spelling added later
// under the same handle, or a typed or numeric form. The catalog lists only
// originals. Each occurrence is a finding at its own span, masked with the
// handle that owns it, so nothing is registered for it. It matches where
// the catalog matches an original, anywhere in the text, except inside a
// longer number, which it would break.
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
		if kind == "" || msg.saved[value] != "" || continuesNumber(text, s.Start, s.End) {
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

// continuesNumber reports whether a digit at either edge of text[start:end]
// belongs to a longer JSON number there: digits, a fraction or an exponent
// run on past the window. Letters, signs and every other byte do not.
func continuesNumber(text string, start, end int) bool {
	digit := func(b byte) bool { return b >= '0' && b <= '9' }
	return digit(text[start]) && numberBefore.MatchString(text[max(0, start-3):start]) ||
		digit(text[end-1]) && numberAfter.MatchString(text[end:min(len(text), end+3)])
}

// The JSON number bytes that can run on into a digit, at most three.
var (
	numberBefore = regexp.MustCompile(`(?:[0-9]|[0-9]\.|[0-9][eE][+-]?)$`)
	numberAfter  = regexp.MustCompile(`^(?:[0-9]|\.[0-9]|[eE][+-]?[0-9])`)
)
