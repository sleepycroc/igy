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

func (s *spellingScan) layerHits(text string, decoded bool) []detect.Finding {
	if !decoded {
		return s.discover(s.opts)
	}
	// Decoded views only supply spellings of registered values.
	opts := s.opts
	opts.RegisteredOnly = true
	return s.detect(text, opts)
}

// Bind matches to occurrences, not strings. The same bytes can be a
// complete value in one member and the tail of a newline escape in another.
func (s *spellingScan) layer(text string, raw func(int) int) {
	units := exitcheck.JSONEscapeUnits(text)
	literals := literalEscapes(text, units)
	for _, hit := range s.layerHits(text, raw != nil) {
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
		if !fitEscapes(&hit, units, literals, raw != nil || alias) {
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

// Logs may embed JSON strings in prose. Find the escape units inside
// those strings once, rather than rescanning the text for every match.
func literalEscapes(text string, units map[int]exitcheck.EscapeUnit) map[int]exitcheck.EscapeUnit {
	if len(units) == 0 || json.Valid([]byte(text)) {
		return units
	}
	protected := make(map[int]exitcheck.EscapeUnit)
	start := -1
	for i, r := range text {
		if r != '"' {
			continue
		}
		if _, escaped := units[i]; escaped {
			continue
		}
		if start >= 0 && json.Valid([]byte(text[start:i+1])) {
			for j := start; j < i; j++ {
				if unit, ok := units[j]; ok {
					protected[j] = unit
				}
			}
		}
		start = -1
		before := strings.TrimRight(text[:i], " \t\r\n")
		if len(before) != 0 && strings.ContainsAny(before[len(before)-1:], `:[{,`) {
			start = i
		}
	}
	return protected
}

// An ordinary path component starts immediately after the separator and
// covers the entire apparent escape tail. A match inside the hex digits
// of a Unicode escape is not a path component. Keep such units intact.
func fitEscapes(hit *detect.Finding, units, literals map[int]exitcheck.EscapeUnit, encoded bool) bool {
	first, cutStart := units[hit.Start]
	last, cutEnd := units[hit.End]
	if !cutStart && !cutEnd {
		return true
	}
	if encoded {
		return false
	}
	if cutStart {
		_, serialized := literals[hit.Start]
		if serialized || hit.Start != first.Start+1 || hit.End < first.End {
			hit.Start = first.Start
		}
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
