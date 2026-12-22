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
// longer number, which it would break. Whether it continues a number is
// decided on the decoded layer: next to an escape in the raw text, the
// decoded view that sees the escaped character decides.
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
		if raw == nil && nextToEscape(text, units, s.Start, s.End) || !fitEscapes(&f, units, raw != nil) {
			continue
		}
		if raw != nil {
			f.Start, f.End = raw(f.Start), raw(f.End)
			if !json.Valid([]byte(`"` + msg.text[f.Start:f.End] + `"`)) {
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

// nextToEscape reports whether the byte before or after text[start:end]
// belongs to a JSON escape or a percent triplet, whose decoded character
// is the real neighbour.
func nextToEscape(text string, units map[int]exitcheck.EscapeUnit, start, end int) bool {
	if u, ok := units[start-1]; ok && u.End == start {
		return true
	}
	if u, ok := units[end+1]; ok && u.Start == end {
		return true
	}
	return percent.MatchString(text[max(0, start-3):start]) || percent.MatchString(text[end:min(len(text), end+3)])
}

// continuesNumber reports whether a digit at either edge of text[start:end]
// belongs to a longer JSON number there: digits, a fraction or an exponent
// run on past the window, or the sign of a number value in a JSON
// document. Letters, other signs and every other byte do not.
func continuesNumber(text string, start, end int) bool {
	digit := func(b byte) bool { return b >= '0' && b <= '9' }
	before, after := text[max(0, start-32):start], text[end:min(len(text), end+32)]
	return digit(text[start]) && numberBefore.MatchString(before) ||
		digit(text[end-1]) && numberAfter.MatchString(after) ||
		digit(text[start]) && signedValue.MatchString(before) && valueEnd.MatchString(after)
}

var (
	// The JSON number bytes that can run on into a digit, at most three.
	numberBefore = regexp.MustCompile(`(?:[0-9]|[0-9]\.|[0-9][eE][+-]?)$`)
	numberAfter  = regexp.MustCompile(`^(?:[0-9]|\.[0-9]|[eE][+-]?[0-9])`)
	// A minus sign in a JSON value position: after an array opening, a
	// comma or a member name's colon, and closed as a value.
	signedValue = regexp.MustCompile(`(?:[\[,]|"[ \t\r\n]*:)[ \t\r\n]*-$`)
	valueEnd    = regexp.MustCompile(`^[ \t\r\n]*[,\]}]`)
	percent     = regexp.MustCompile(`^%[[:xdigit:]]{2}|%[[:xdigit:]]{2}$`)
)
