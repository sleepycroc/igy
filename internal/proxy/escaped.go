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
// valid unescaped content on every layer. mask also receives the number
// tokens text held before any splice, clipped to the bytes a splice left:
// a splice can leave a nested document unparseable, or take part of a
// number, but the rest of that number is still a number.
func (x *exchange) escaped(ctx context.Context, text string, result bool, mask spanMask) (string, error) {
	if !strings.Contains(text, `\`) {
		return mask(text, nil)
	}
	m, err := x.savedMatcher(ctx)
	if err != nil {
		return "", err
	}
	hits, err := m.find(text, false)
	if err != nil {
		return "", err
	}
	// A contained match is covered by its container; a partial overlap
	// cannot be masked without exposing part of one value.
	slices.SortFunc(hits, func(a, b escapedMatch) int {
		return cmp.Or(cmp.Compare(a.start, b.start), cmp.Compare(b.end, a.end))
	})
	var parts []string
	var splices []splice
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
		handle, maskErr := mask(hit.value, nil)
		if maskErr != nil {
			return "", maskErr
		}
		if _, parseErr := token.Parse(handle); parseErr != nil && handle != engine.DeletedMarker {
			return "", errWire
		}
		parts = append(parts, text[pos:hit.start], handle)
		splices = append(splices, splice{hit.start, hit.end, len(handle)})
		pos = hit.end
	}
	if pos == 0 {
		return mask(text, nil)
	}
	return mask(strings.Join(append(parts, text[pos:]), ""), shifted(numberSpans(text, result), splices))
}

// spanMask masks a text given the number-token spans it carried over from
// before a splice; maskText adds the spans of the text itself.
type spanMask func(text string, carried []vault.Span) (string, error)

// splice is text[start:end] replaced by a handle of the given length.
type splice struct{ start, end, length int }

// shifted moves number spans to where they are once the splices are made.
// A splice that takes part of a span leaves the rest of it a span.
func shifted(numbers []vault.Span, splices []splice) []vault.Span {
	var out []vault.Span
	for _, n := range numbers {
		start, delta := n.Start, 0
		for _, s := range splices {
			if s.end <= start {
				delta += s.length - (s.end - s.start)
				continue
			}
			if s.start >= n.End {
				break
			}
			if s.start > start {
				out = append(out, vault.Span{Start: start + delta, End: s.start + delta})
			}
			delta += s.length - (s.end - s.start)
			start = s.end
		}
		if start < n.End {
			out = append(out, vault.Span{Start: start + delta, End: n.End + delta})
		}
	}
	return out
}

// Load the store once per request, not per record or text. A value deleted
// later in this request stays in the matcher and is still masked.
func (x *exchange) savedMatcher(ctx context.Context) (*matcher, error) {
	if x.saved != nil {
		return x.saved, nil
	}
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
	x.saved = newMatcher(values)
	return x.saved, nil
}
