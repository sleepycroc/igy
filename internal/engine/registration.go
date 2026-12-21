package engine

import (
	"context"
	"regexp"
	"strings"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

var (
	numericSpelling = regexp.MustCompile(`^\+?(?:[0-9]+|\([0-9]+\))(?:[ -]*(?:[0-9]+|\([0-9]+\)))*(?:\.[0-9]+)?$`)
	separators      = strings.NewReplacer("(", "", ")", "", " ", "", "-", "")
)

// A deduplicated entry retains only its first plaintext. Test literals
// in the input against the vault's exact reservations, not a guess about
// which variants of the first spelling were subsequently accepted.
func (e *Engine) claimedNumbers(ctx context.Context, msg *message) error {
	if msg.source != ModelBound || !strings.ContainsAny(msg.text, "0123456789") {
		return nil
	}
	exact, err := e.v.ExactAliases(ctx)
	if err != nil {
		return err
	}
	for _, bounds := range detect.NumberRuns(msg.text) {
		raw := msg.text[bounds[0]:bounds[1]]
		handle := exact(raw)
		if handle == "" || msg.numbers[raw].handle == handle {
			continue
		}
		r, resolveErr := e.v.Resolve(ctx, handle)
		if resolveErr != nil {
			return resolveErr
		}
		if r.Status != vault.Live || msg.metadata[handle].Token == "" {
			return vault.ErrDenied
		}
		msg.numbers[raw] = savedNumber{original: r.Value, handle: handle}
		msg.opts.Registered = append(msg.opts.Registered, detect.Registered{
			Type: detect.Kind(msg.metadata[handle].Type), Normalized: raw,
		})
	}
	return nil
}

type savedNumber struct {
	original string
	handle   string
}

func (msg message) existingHandle(m match, value string) (string, error) {
	if n, ok := msg.numbers[msg.text[m.Start:m.End]]; ok {
		return n.handle, nil
	}
	if msg.decoded && m.Registered && m.Type == detect.Name {
		if handle := msg.handles[normalize(m.Type, value)]; handle != "" {
			return handle, nil
		}
	}
	if !msg.opts.RegisteredOnly {
		return "", nil
	}
	if handle := msg.handles[value]; handle != "" {
		return handle, nil
	}
	return "", vault.ErrUnknown
}

// Raw matches reuse a handle without claiming a new spelling. An exact
// registration wins over a separated alias.
func (msg message) indexForms(forms []detect.Registered, n savedNumber) {
	for _, form := range forms {
		raw := form.Normalized
		if raw != n.original && msg.saved[raw] != "" {
			continue
		}
		msg.handles[raw] = n.handle
		if detect.JSONNumber(raw) {
			msg.numbers[raw] = n
		}
	}
}

// RegisteredValues supplies the same literal spellings to the proxy's
// numeric prefilter and the engine's decoded scan. A masked or opaque value
// must never register just the digits it happens to contain.
func RegisteredValues(source Source, kind token.Type, value string) ([]detect.Registered, error) {
	values := []detect.Registered{{Type: detect.Kind(kind), Normalized: value}}
	switch kind {
	case token.PHONE, token.CARD, token.RRN:
		raw := strings.Trim(value, " ")
		if !numericSpelling.MatchString(raw) {
			return values, nil
		}
		if source == ModelBound {
			literal := separators.Replace(strings.TrimPrefix(raw, "+"))
			if literal != value {
				values = append(values, detect.Registered{Type: detect.Kind(kind), Normalized: literal})
			}
		}
		if strings.Contains(raw, ".") {
			return values, nil
		}
	case token.KEY, token.PW, token.EMAIL, token.NAME:
		// Separators are data, not display formatting.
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
