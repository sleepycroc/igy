package engine

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/vault"
)

// Scan the literal registrations and their JSON spellings at every layer.
// Only the input is decoded: a percent triplet in a password is data.
func (msg message) candidates() ([]detect.Finding, error) {
	if msg.source == "" || len(msg.saved) == 0 || !strings.ContainsAny(msg.text, `\%`) {
		return msg.discover(msg.opts), nil
	}
	aliases := make(map[string]string)
	for value, kind := range msg.saved {
		forms, err := JSONSpellings(value)
		if err != nil {
			return nil, err
		}
		for _, spelling := range forms {
			if msg.saved[spelling] != "" || aliases[spelling] != "" {
				continue
			}
			aliases[spelling] = value
			msg.opts.Registered = append(msg.opts.Registered, detect.Registered{Type: kind, Normalized: spelling})
		}
	}
	scan := spellingScan{message: msg, aliases: aliases}
	scan.layer(msg.text, nil)
	for text, raw := range exitcheck.DecodedViews(msg.text) {
		scan.layer(text, raw)
	}
	return scan.found, nil
}

// discover finds values in msg.text. Registered values are matched over
// every byte; the detectors for new values run only on the pieces between
// the number tokens in msg.numbers, so they never see a number's bytes.
func (msg message) discover(opts detect.Options) []detect.Finding {
	if len(msg.numbers) == 0 {
		return msg.detect(msg.text, opts)
	}
	pieces := make([]vault.Span, 0, len(msg.numbers)+1)
	at := 0
	for _, n := range msg.numbers {
		pieces = append(pieces, vault.Span{Start: at, End: n.Start})
		at = n.End
	}
	pieces = append(pieces, vault.Span{Start: at, End: len(msg.text)})
	within := func(f detect.Finding) bool {
		return slices.ContainsFunc(pieces, func(p vault.Span) bool { return p.Start <= f.Start && f.End <= p.End })
	}
	registered := opts
	registered.RegisteredOnly = true
	var found []detect.Finding
	for _, f := range msg.detect(msg.text, registered) {
		if !within(f) {
			found = append(found, f)
		}
	}
	for _, p := range pieces {
		for _, f := range msg.detect(msg.text[p.Start:p.End], opts) {
			f.Start, f.End = f.Start+p.Start, f.End+p.Start
			found = append(found, f)
		}
	}
	return found
}

type spellingScan struct {
	aliases map[string]string
	found   []detect.Finding
	message
}

// A normalized projection that cuts an escape in serialized JSON is
// not a complete spelling at this layer. Widening it would claim a
// different value. Exact originals are matched separately.
func (msg message) projections() []detect.Finding {
	hits := msg.detect(msg.text, detect.Options{Registered: msg.projected, RegisteredOnly: true})
	if len(hits) == 0 || !strings.Contains(msg.text, `\`) || !json.Valid([]byte(msg.text)) {
		return hits
	}
	units := exitcheck.JSONEscapeUnits(msg.text)
	return slices.DeleteFunc(hits, func(f detect.Finding) bool {
		_, start := units[f.Start]
		_, end := units[f.End]
		return start || end
	})
}

// Bind matches to occurrences, not strings. The same bytes can be a
// complete value in one member and the tail of a newline escape in another.
func (s *spellingScan) layer(text string, raw func(int) int) {
	var hits []detect.Finding
	if raw != nil {
		// Decoded views only supply spellings of registered values.
		opts := s.opts
		opts.RegisteredOnly = true
		hits = s.detect(text, opts)
	} else {
		hits = s.discover(s.opts)
	}
	bounds := spellingBounds(text, hits)
	for _, hit := range hits {
		if !hit.Registered {
			if raw == nil {
				s.found = append(s.found, hit)
			}
			continue
		}
		value := text[hit.Start:hit.End]
		original, alias := s.aliases[value]
		if alias {
			value = original
		}
		if !bounds.fit(&hit, value, raw != nil || alias) {
			continue
		}
		if raw != nil {
			hit.Start, hit.End = raw(hit.Start), raw(hit.End)
			spelling := s.text[hit.Start:hit.End]
			if spelling == value || s.saved[value] == "" || !json.Valid([]byte(`"`+spelling+`"`)) {
				continue
			}
		}
		span := vault.Span{Start: hit.Start, End: hit.End}
		if s.text[hit.Start:hit.End] != value {
			if _, exists := s.encoded[span]; exists || s.saved[s.text[hit.Start:hit.End]] != "" {
				continue
			}
			s.encoded[span] = value
		}
		s.found = append(s.found, hit)
	}
}

type boundaries struct {
	units    map[int]exitcheck.EscapeUnit
	literals map[vault.Span]bool
}

// In ordinary text, a detector can independently delimit a literal. A
// path separator is not part of it just because the next letter could
// complete a JSON escape. Actual JSON must still use whole escape units.
func spellingBounds(text string, hits []detect.Finding) boundaries {
	b := boundaries{units: exitcheck.JSONEscapeUnits(text)}
	if len(b.units) != 0 && !json.Valid([]byte(text)) {
		b.literals = make(map[vault.Span]bool)
		for _, f := range hits {
			if !f.Registered {
				b.literals[vault.Span{Start: f.Start, End: f.End}] = true
			}
		}
	}
	return b
}

// Reject partial encoded spellings. For ambiguous saved literals, widen
// the replacement to avoid breaking a serialized string.
func (b boundaries) fit(hit *detect.Finding, value string, encoded bool) bool {
	first, cutStart := b.units[hit.Start]
	last, cutEnd := b.units[hit.End]
	if !cutStart && !cutEnd {
		return true
	}
	if encoded {
		return false
	}
	if b.literals != nil {
		if b.literals[vault.Span{Start: hit.Start, End: hit.End}] {
			return true
		}
		// The registry supplies the boundaries even when adjacent word
		// characters hide this occurrence from the surrounding-text scan.
		// Check only the matched bytes, never an encoded or JSON fragment.
		for _, f := range detect.Candidates(value, detect.Options{}) {
			if f.Start == 0 && f.End == len(value) {
				return true
			}
		}
	}
	if cutStart {
		hit.Start = first.Start
	}
	if cutEnd {
		hit.End = last.End
	}
	return true
}

// An extended overlap still represents the full union, not one constituent.
func (msg message) value(f detect.Finding) string {
	if value, ok := msg.encoded[vault.Span{Start: f.Start, End: f.End}]; ok {
		return value
	}
	return msg.text[f.Start:f.End]
}
