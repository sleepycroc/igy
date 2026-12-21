package engine

import (
	"encoding/json"
	"strings"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/exitcheck"
)

// Feed alternate spellings into the same registered-value search as raw
// text. The matcher and overlap resolver always work in source bytes.
func (msg *message) addSpellings() error {
	if len(msg.saved) == 0 || !strings.ContainsAny(msg.text, `\%`) {
		return nil
	}
	msg.encoded = make(map[string]string)
	if strings.Contains(msg.text, `\`) {
		for value := range msg.saved {
			forms, err := JSONSpellings(value)
			if err != nil {
				return err
			}
			for _, spelling := range forms {
				msg.registerSpelling(spelling, value)
			}
		}
	}
	// Mixed hex case, partial Unicode escapes, and nested encodings have
	// combinatorially many variants. Register only those present in the
	// input. Never accept a decoded hit spanning a JSON string delimiter.
	opts := msg.opts
	for text, raw := range exitcheck.DecodedViews(msg.text) {
		for _, hit := range detect.Candidates(text, opts) {
			if !hit.Registered {
				continue
			}
			value := text[hit.Start:hit.End]
			if original, ok := msg.encoded[value]; ok {
				value = original
			}
			spelling := msg.text[raw(hit.Start):raw(hit.End)]
			if spelling != value && json.Valid([]byte(`"`+spelling+`"`)) {
				msg.registerSpelling(spelling, value)
			}
		}
	}
	return nil
}

func (msg *message) registerSpelling(spelling, value string) {
	kind, saved := msg.saved[value]
	if !saved || msg.saved[spelling] != "" || msg.encoded[spelling] != "" {
		return
	}
	msg.encoded[spelling] = value
	msg.opts.Registered = append(msg.opts.Registered, detect.Registered{Type: kind, Normalized: spelling})
}

// Reuse the original identity only for a whole matched spelling. An
// extended overlap still represents the full union, not one constituent.
func (msg message) value(f detect.Finding) string {
	raw := msg.text[f.Start:f.End]
	if value, ok := msg.encoded[raw]; ok {
		return value
	}
	return raw
}
