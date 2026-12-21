package engine

import (
	"encoding/json"
	"strings"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/vault"
)

// Scan the literal registrations and their JSON spellings at every layer.
// Only the input is decoded: a percent triplet in a password is data.
func (msg message) candidates() ([]detect.Finding, error) {
	if msg.source == "" || len(msg.saved) == 0 || !strings.ContainsAny(msg.text, `\%`) {
		return detect.Candidates(msg.text, msg.opts), nil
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

type spellingScan struct {
	message
	aliases map[string]string
	found   []detect.Finding
}

// Bind matches to occurrences, not strings. The same bytes can be a
// complete value in one member and the tail of a newline escape in another.
func (s *spellingScan) layer(text string, raw func(int) int) {
	units := exitcheck.JSONEscapeUnits(text)
	for _, hit := range detect.Candidates(text, s.opts) {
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
		if !fitEscapes(&hit, units, raw != nil || alias) {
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

// An encoded spelling cut by an escape unit is not that value, so reject
// it. A complete literal is always masked; widen it over any escape unit
// it cuts so JSON input stays valid.
func fitEscapes(hit *detect.Finding, units map[int]exitcheck.EscapeUnit, encoded bool) bool {
	first, cutStart := units[hit.Start]
	last, cutEnd := units[hit.End]
	if !cutStart && !cutEnd {
		return true
	}
	if encoded {
		return false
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
	raw := msg.text[f.Start:f.End]
	if original, ok := msg.aliases[raw]; ok && msg.saved[raw] == "" {
		return original
	}
	return raw
}
