package engine

import (
	"regexp"
	"strings"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/token"
)

var (
	numericSpelling = regexp.MustCompile(`^\+?(?:[0-9]+|\([0-9]+\))(?:[ -]*(?:[0-9]+|\([0-9]+\)))*(?:\.[0-9]+)?$`)
	separators      = strings.NewReplacer("(", "", ")", "", " ", "", "-", "")
)

type savedNumber struct {
	original string
	handle   string
}

// Numeric matches reuse the saved handle without claiming a new spelling
// in the vault. An exact registration wins over a separated alias.
func (msg message) indexNumbers(forms []detect.Registered, n savedNumber) {
	for _, form := range forms {
		raw := form.Normalized
		if detect.JSONNumber(raw) && (raw == n.original || msg.saved[raw] == "") {
			msg.numbers[raw] = n
		}
	}
}

// RegisteredValues supplies the same literal spellings to the proxy's
// numeric prefilter and the engine's raw scan. A masked or opaque value
// must never register just the digits it happens to contain.
func RegisteredValues(source Source, kind token.Type, value string) ([]detect.Registered, error) {
	values := []detect.Registered{{Type: detect.Kind(kind), Normalized: value}}
	raw := strings.Trim(value, " ")
	numeric := numericSpelling.MatchString(raw)
	if source == ModelBound && numeric {
		// A decimal point is part of the literal. Never project a value
		// through a type normalizer that drops punctuation or adds digits.
		literal := separators.Replace(strings.TrimPrefix(raw, "+"))
		if literal != value {
			values = append(values, detect.Registered{Type: detect.Kind(kind), Normalized: literal})
		}
	}
	if (!numeric || strings.Contains(raw, ".")) && (kind == token.PHONE || kind == token.CARD || kind == token.RRN) {
		return values, nil
	}
	norm, err := token.Normalize(kind, value)
	if err != nil {
		return nil, err
	}
	if norm != "" && norm != value && (source != ModelBound || !detect.JSONNumber(norm)) {
		values = append(values, detect.Registered{Type: detect.Kind(kind), Normalized: norm})
	}
	return values, nil
}
