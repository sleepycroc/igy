package proxy

import (
	"cmp"
	"context"
	"encoding/json/jsontext"
	"slices"
	"strings"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

// Match against an unescaped view, not a parsed object. This also sees
// truncated records and members shadowed by a duplicate name. Only splice
// matched ranges into the original, keeping all other escapes verbatim.
func (x *exchange) escaped(ctx context.Context, text string, mask func(string) (string, error)) (string, error) {
	if !strings.Contains(text, `\`) {
		return mask(text)
	}
	values, err := x.savedValues(ctx)
	if err != nil {
		return "", err
	}
	if len(values) == 0 {
		return mask(text)
	}
	hits, err := escapedMatches(text, values)
	if err != nil {
		return "", err
	}
	var parts []string
	pos := 0
	for _, hit := range hits {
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

type escapedMatch struct {
	value      string
	start, end int
}

// A wrapper can itself be truncated. Follow successive escape layers
// without decoding objects, retaining offsets into the original bytes.
// Limit cumulative work for inputs that reveal only one escape per pass.
func escapedMatches(text string, values []detect.Registered) ([]escapedMatch, error) {
	var hits []escapedMatch
	view := escapeView{text: text}
	budget := 16 * len(text)
	for strings.Contains(view.text, `\`) {
		budget -= len(view.text)
		if budget < 0 {
			return nil, errWire
		}
		next := view.unescape()
		if len(next.text) == len(view.text) {
			break
		}
		view = next
		for _, hit := range detect.Detect(view.text, detect.Options{Registered: values}) {
			if !hit.Registered {
				continue
			}
			start, end := view.offsets[hit.Start], view.offsets[hit.End]
			value := view.text[hit.Start:hit.End]
			if value != text[start:end] {
				hits = append(hits, escapedMatch{value, start, end})
			}
		}
	}
	slices.SortFunc(hits, func(a, b escapedMatch) int { return cmp.Compare(a.start, b.start) })
	return slices.Compact(hits), nil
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

// Each decoded byte maps to its raw byte boundary. A finding always ends
// on a rune boundary, including for surrogate pairs. Invalid escapes are
// ordinary text and cannot prevent a later valid escape being recognized.
type escapeView struct {
	text    string
	offsets []int
}

func (v escapeView) unescape() escapeView {
	text := v.text
	buf := make([]byte, 0, len(text))
	// Decoding only shrinks the input, so writes never overtake unread offsets.
	offsets := v.offsets[:0]
	if offsets == nil {
		offsets = make([]int, 0, len(text)+1)
	}
	for i := 0; i < len(text); {
		start := i
		if v.offsets != nil {
			start = v.offsets[i]
		}
		if text[i] == '\\' {
			if decoded, size := decodeEscape(text[i:]); size > 0 {
				buf = append(buf, decoded...)
				for range decoded {
					offsets = append(offsets, start)
				}
				i += size
				continue
			}
		}
		offsets = append(offsets, start)
		buf = append(buf, text[i])
		i++
	}
	end := len(text)
	if v.offsets != nil {
		end = v.offsets[len(text)]
	}
	return escapeView{string(buf), append(offsets, end)}
}

func decodeEscape(text string) ([]byte, int) {
	size := 2
	if strings.HasPrefix(text, `\u`) {
		size = 6
		if len(text) >= 12 && (text[2] == 'd' || text[2] == 'D') &&
			strings.ContainsRune("89aAbB", rune(text[3])) && text[6:8] == `\u` {
			size = 12
		}
	}
	if len(text) < size {
		return nil, 0
	}
	decoded, err := jsontext.AppendUnquote(nil, `"`+text[:size]+`"`)
	if err != nil {
		return nil, 0
	}
	return decoded, size
}
