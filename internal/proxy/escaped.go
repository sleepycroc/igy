package proxy

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

// Match escaped spellings in the raw text, not a parsed object. This also
// sees truncated records and members shadowed by a duplicate name. Only
// splice matched ranges into the original, keeping all other escapes
// verbatim. A handle has no quote, backslash or control byte, so it is
// valid unescaped content on every layer. mask receives the number-token
// spans of the text it masks, found in text before any splice: a splice
// can leave a nested document unparseable, but its numbers stay numbers.
func (x *exchange) escaped(ctx context.Context, text string, mask spanMask) (string, error) {
	numbers := numberSpans(text)
	if !strings.Contains(text, `\`) {
		return mask(text, numbers)
	}
	m, err := x.savedMatcher(ctx)
	if err != nil {
		return "", err
	}
	hits, err := m.find(text, false)
	if err != nil {
		return "", err
	}
	hits = spliceMatches(text, hits)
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
		return mask(text, numbers)
	}
	return mask(strings.Join(append(parts, text[pos:]), ""), shifted(numbers, splices))
}

// The matcher visits offsets left to right. A separator followed by an
// escaped initial can also decode as that initial one layer deeper. Keep
// the narrower spelling only for the same value and end, never for a
// different overlapping secret.
func spliceMatches(text string, hits []escapedMatch) []escapedMatch {
	out := hits[:0]
	for _, hit := range hits {
		if n := len(out); n > 0 {
			prev := out[n-1]
			if prev.end == hit.end && prev.value == hit.value && strings.Trim(text[prev.start:hit.start], `\`) == "" {
				out[n-1] = hit
				continue
			}
		}
		out = append(out, hit)
	}
	// A serialized escape cannot be split. Its boundary map excludes
	// both edges, so a complete preceding unit is never consumed.
	if len(out) != 0 && strings.Contains(text, `"`) {
		units := engine.SerializedEscapes(text, exitcheck.JSONEscapeUnits(text))
		for i, hit := range out {
			if unit, inside := units[hit.start]; inside {
				out[i].start = unit.Start
			}
		}
	}
	return out
}

// spanMask masks a text whose number-token spans are given.
type spanMask func(text string, numbers []vault.Span) (string, error)

// splice is text[start:end] replaced by a handle of the given length.
type splice struct{ start, end, length int }

// shifted moves number spans to where they are once the splices are made,
// dropping any span a splice overlaps.
func shifted(numbers []vault.Span, splices []splice) []vault.Span {
	out := make([]vault.Span, 0, len(numbers))
	for _, n := range numbers {
		delta, kept := 0, true
		for _, s := range splices {
			if s.start < n.End && n.Start < s.end {
				kept = false
			}
			if s.end <= n.Start {
				delta += s.length - (s.end - s.start)
			}
		}
		if kept {
			out = append(out, vault.Span{Start: n.Start + delta, End: n.End + delta})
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
