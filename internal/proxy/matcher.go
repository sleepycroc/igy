package proxy

import (
	"strings"
	"unicode/utf8"

	"github.com/sleepycroc/igy/internal/detect"
)

// A trie of saved values, matched against JSON-escaped spellings without
// enumerating them: candidate bytes are decoded lazily from every raw
// offset, so a preceding escape can never hide a value starting there.
type matcher struct {
	root trieNode
	// Exact matching, plus collapsed whitespace when a Name is saved.
	modes []bool
	first [256]bool
	// structural is set when a saved value touches JSON structure.
	structural bool
}

type trieNode struct {
	next  map[byte]*trieNode
	value string
	// Any saved value ends here; name marks a Name, which also matches
	// with collapsed whitespace like the raw detector.
	end, name bool
}

func newMatcher(values []detect.Registered) *matcher {
	m := &matcher{modes: []bool{false}}
	for _, v := range values {
		if v.Normalized == "" {
			continue
		}
		m.structural = m.structural || structural(v.Normalized)
		m.first[v.Normalized[0]] = true
		n := &m.root
		for i := range len(v.Normalized) {
			if n.next == nil {
				n.next = make(map[byte]*trieNode)
			}
			child := n.next[v.Normalized[i]]
			if child == nil {
				child = &trieNode{}
				n.next[v.Normalized[i]] = child
			}
			n = child
		}
		n.value, n.end = v.Normalized, true
		n.name = n.name || v.Type == detect.Name
		if v.Type == detect.Name && len(m.modes) == 1 {
			m.modes = append(m.modes, true)
		}
	}
	return m
}

type escapedMatch struct {
	value             string
	start, end, depth int
}

// Each escape layer must be valid JSON string content, so a match never
// includes an unescaped delimiter. Units are decoded once per layer and raw
// offset, so restarting at every offset stays linear even in text encoded
// many times. Runaway input fails closed instead of being forwarded unscanned.
// With raw set, plain matches in the text itself are reported as well.
func (m *matcher) find(text string, raw bool) ([]escapedMatch, error) {
	d := units{text: text, budget: 64*len(text) + 1<<16}
	var hits []escapedMatch
	for start := range len(text) {
		if text[start] != '\\' && !m.first[text[start]] {
			continue
		}
		hits = m.from(&d, start, raw, hits)
		if d.budget < 0 {
			return nil, errWire
		}
	}
	if raw || len(hits) == 0 {
		return hits, nil
	}
	// Text outside serialized strings has identity offsets. Inside them
	// bind the trie candidates to the characters of each enclosing layer
	// before resolving overlaps or handing any span to the splicer.
	if strings.Contains(text, `"`) {
		if err := (sourceLayer{text: text}).bind(hits, &d.budget); err != nil {
			return nil, err
		}
	}
	return distinctOccurrences(hits), nil
}

// Use the first complete spelling at the shallowest matching depth.
// At equal depth the first walk includes the entire initial unit, even
// if its last hex digit could also begin the value. Decoding further
// must not reinterpret a preceding path separator as value data.
func distinctOccurrences(hits []escapedMatch) []escapedMatch {
	out := hits[:0]
	for _, hit := range hits {
		if n := len(out); n > 0 && out[n-1].end == hit.end && out[n-1].value == hit.value {
			if hit.depth < out[n-1].depth {
				out[n-1] = hit
			}
		} else {
			out = append(out, hit)
		}
	}
	return out
}

// Layer 0 is the raw text, which the engine scans itself. A deeper layer
// differs only after its input reveals a backslash.
func (m *matcher) from(d *units, start int, raw bool, hits []escapedMatch) []escapedMatch {
	for _, collapse := range m.modes {
		for depth := 0; ; depth++ {
			value, end, backslash := m.walk(d, depth, start, collapse)
			if value != "" && (raw && depth == 0 || depth > 0 && d.text[start:end] != value) {
				// Decoding depth describes the matched bytes, not the
				// preceding path separator or escape unit.
				hits = append(hits, escapedMatch{value, start, end, depth})
			}
			if !backslash {
				break
			}
		}
	}
	return hits
}

// The longest value along the walk, and whether a backslash was read.
func (m *matcher) walk(d *units, depth, pos int, collapse bool) (string, int, bool) {
	n := &m.root
	value, end, backslash, space := "", 0, false, false
	for {
		u := d.at(depth, pos)
		if u.size == 0 {
			return value, end, backslash
		}
		pos = u.end
		char := u.bytes[:u.size]
		backslash = backslash || char[0] == '\\'
		if collapse {
			r, _ := utf8.DecodeRune(char)
			if detect.IsNameSpace(r) && space {
				continue
			}
			if space = detect.IsNameSpace(r); space {
				char = []byte{' '}
			}
		}
		for _, b := range char {
			if n = n.next[b]; n == nil {
				return value, end, backslash
			}
		}
		if n.end && (!collapse || n.name) {
			value, end = n.value, pos
		}
	}
}
