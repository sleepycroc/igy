package proxy

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

// Match escaped spellings in the raw text, not a parsed object. This also
// sees truncated records and members shadowed by a duplicate name. Only
// splice matched ranges into the original, keeping all other escapes
// verbatim. A handle has no quote, backslash or control byte, so it is
// valid unescaped content on every layer.
func (x *exchange) escaped(ctx context.Context, text string, mask func(string) (string, error)) (string, error) {
	if !strings.Contains(text, `\`) {
		return mask(text)
	}
	values, err := x.savedValues(ctx)
	if err != nil {
		return "", err
	}
	hits, err := newMatcher(values).find(text)
	if err != nil {
		return "", err
	}
	// A contained match is covered by its container; a partial overlap
	// cannot be masked without exposing part of one value.
	slices.SortFunc(hits, func(a, b escapedMatch) int {
		return cmp.Or(cmp.Compare(a.start, b.start), cmp.Compare(b.end, a.end))
	})
	var parts []string
	pos := 0
	for _, hit := range hits {
		if hit.end <= pos {
			continue
		}
		if hit.start < pos {
			return "", errWire
		}
		// Let the engine resolve the original spelling and claim notices.
		// Never put an unescaped value back into the serialized string.
		handle, maskErr := mask(hit.value)
		if maskErr != nil {
			return "", maskErr
		}
		if _, parseErr := token.Parse(handle); parseErr != nil && handle != engine.DeletedMarker {
			return "", errWire
		}
		parts = append(parts, text[pos:hit.start], handle)
		pos = hit.end
	}
	if pos == 0 {
		return mask(text)
	}
	return mask(strings.Join(append(parts, text[pos:]), ""))
}

func (x *exchange) savedValues(ctx context.Context) ([]detect.Registered, error) {
	list, err := x.vault.List(ctx)
	if err != nil {
		return nil, err
	}
	values := make([]detect.Registered, 0, len(list))
	for _, entry := range list {
		if !entry.DeletedAt.IsZero() {
			continue
		}
		r, resolveErr := x.vault.Resolve(ctx, entry.Token)
		if resolveErr != nil {
			return nil, resolveErr
		}
		if r.Status != vault.Live {
			return nil, vault.ErrDenied
		}
		values = append(values, detect.Registered{Type: detect.Kind(entry.Type), Normalized: r.Value})
	}
	return values, nil
}
