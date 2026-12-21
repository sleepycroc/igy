package engine

import (
	"regexp"
	"strings"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/token"
)

var (
	numericSpelling = regexp.MustCompile(`^\+?(?:[0-9]+|\([0-9]+\))(?:[ .-]*(?:[0-9]+|\([0-9]+\)))*$`)
	separators      = strings.NewReplacer("+", "", "(", "", ")", "", " ", "", "-", "", ".", "")
)

// RegisteredValues supplies the same literal spellings to the proxy's
// numeric prefilter and the engine's raw scan. A masked or opaque value
// must never register just the digits it happens to contain.
func RegisteredValues(source Source, kind token.Type, value string) ([]detect.Registered, error) {
	values := []detect.Registered{{Type: detect.Kind(kind), Normalized: value}}
	raw := strings.TrimSpace(value)
	numeric := numericSpelling.MatchString(raw)
	if !numeric && (kind == token.PHONE || kind == token.CARD || kind == token.RRN) {
		return values, nil
	}
	norm, err := token.Normalize(kind, value)
	if err != nil {
		return nil, err
	}
	add := func(form string) {
		if form != value && form != "" {
			values = append(values, detect.Registered{Type: detect.Kind(kind), Normalized: form})
		}
	}
	add(norm)
	if source == ModelBound && numeric {
		digits := separators.Replace(raw)
		if digits != norm {
			add(digits)
		}
		if international := strings.TrimPrefix(norm, "+"); kind == token.PHONE && international != digits {
			add(international)
		}
	}
	return values, nil
}
