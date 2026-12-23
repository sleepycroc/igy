package proxy

import (
	"slices"
	"strings"
)

// offsets maps the start of each decoded UTF-8 character to the start of
// its complete encoding in the original input. The sentinel after the last
// byte supplies the last unit's end. The outermost layer is the identity.
type sourceLayer struct {
	text    string
	offsets []int
}

func (l sourceLayer) raw(pos int) int {
	if l.offsets == nil {
		return pos
	}
	return l.offsets[pos]
}

// Decode a string once, composing its character ranges with the parent's.
// For example, the four backslashes of a twice-wrapped Unicode escape
// eventually belong to one character, not four possible splice points.
func (l sourceLayer) child(start, end int) (sourceLayer, bool) {
	text, offsets, err := unquote(l.text[start:end])
	if err != nil {
		// A quote pair in prose need not be a serialized string.
		return sourceLayer{}, false
	}
	for i, pos := range offsets {
		offsets[i] = l.raw(start + pos)
	}
	return sourceLayer{text: text, offsets: offsets}, true
}

// The raw matcher also sees fragments and shadowed members. Walk quoted
// strings in source order rather than requiring the whole log to parse.
// A backslash outside a string (for example a directory separator) does
// not introduce a layer.
func (l sourceLayer) bind(hits []escapedMatch, budget *int) error {
	*budget -= len(l.text)
	if *budget < 0 {
		return errWire
	}
	start := -1
	for i := 0; i < len(l.text); i++ {
		switch l.text[i] {
		case '\\':
			i++
		case '"':
			if start < 0 {
				start = i
				continue
			}
			left := start
			start = -1
			if !strings.Contains(l.text[left:i], `\`) {
				continue
			}
			hits = hitsFrom(hits, l.raw(left+1))
			if len(hits) == 0 {
				return nil
			}
			rest := hitsFrom(hits, l.raw(i))
			if err := l.bindString(left, i+1, hits[:len(hits)-len(rest)], budget); err != nil {
				return err
			}
			hits = rest
		}
	}
	return nil
}

func (l sourceLayer) bindString(start, end int, hits []escapedMatch, budget *int) error {
	if len(hits) == 0 {
		return nil
	}
	child, ok := l.child(start, end)
	if !ok {
		// Not a serialized string. Keep the raw fragment matches.
		return nil
	}
	child.cover(hits)
	if strings.Contains(child.text, `"`) {
		return child.bind(hits, budget)
	}
	return nil
}

func hitsFrom(hits []escapedMatch, pos int) []escapedMatch {
	for len(hits) != 0 && hits[0].start < pos {
		hits = hits[1:]
	}
	return hits
}

// A match is the union of the units it intersects. The first boundary
// at or after the exclusive end leaves the next character untouched.
func (l sourceLayer) cover(hits []escapedMatch) {
	for i, hit := range hits {
		first, exact := slices.BinarySearch(l.offsets, hit.start)
		if !exact {
			first--
		}
		hits[i].start = l.offsets[first]
		if hit.end <= l.offsets[len(l.text)] {
			last, _ := slices.BinarySearch(l.offsets, hit.end)
			hits[i].end = l.offsets[last]
		}
	}
}
