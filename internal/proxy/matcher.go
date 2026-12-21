package proxy

import (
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
	value      string
	start, end int
}

// Numbers have no escape layers. Check every offset, including digits
// following a sign or inside a fraction or exponent.
func (m *matcher) containsLiteral(text string) bool {
	d := units{text: text}
	for i := range len(text) {
		if m.first[text[i]] {
			if value, _, _ := m.walk(&d, 0, i, false); value != "" {
				return true
			}
		}
	}
	return false
}

// Each escape layer must be valid JSON string content, so a match never
// includes an unescaped delimiter. Units are decoded once per layer and raw
// offset, so restarting at every offset stays linear even in text encoded
// many times. Runaway input fails closed instead of being forwarded unscanned.
func (m *matcher) find(text string) ([]escapedMatch, error) {
	d := units{text: text, budget: 64*len(text) + 1<<16}
	var hits []escapedMatch
	for start := range len(text) {
		if text[start] != '\\' && !m.first[text[start]] {
			continue
		}
		hits = m.from(&d, start, hits)
		if d.budget < 0 {
			return nil, errWire
		}
	}
	return hits, nil
}

// Layer 0 is the raw text, which the engine scans itself. A deeper layer
// differs only after its input reveals a backslash.
func (m *matcher) from(d *units, start int, hits []escapedMatch) []escapedMatch {
	for _, collapse := range m.modes {
		for depth := 0; ; depth++ {
			value, end, backslash := m.walk(d, depth, start, collapse)
			if depth > 0 && value != "" && d.text[start:end] != value {
				hits = append(hits, escapedMatch{value, ambiguousStart(d.text, start, depth), end})
			}
			if !backslash {
				break
			}
		}
	}
	return hits
}

// An odd backslash run before the match would escape the handle's first
// byte on some layer. That backslash is ambiguous, so mask it with the value.
func ambiguousStart(text string, start, depth int) int {
	run := 0
	for run < start && text[start-run-1] == '\\' {
		run++
	}
	return start - run%(1<<min(depth, 30))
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
