package proxy

import (
	"strconv"
	"unicode/utf16"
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

// Each escape layer must be valid JSON string content, so a match never
// includes an unescaped delimiter. Inputs that make the layered decoders
// re-read too much fail closed instead of being forwarded unscanned.
func (m *matcher) find(text string) ([]escapedMatch, error) {
	budget := 32*len(text) + 1<<16
	c := cursor{raw: rawText{budget: &budget, text: text}}
	var hits []escapedMatch
	for start := range len(text) {
		if text[start] != '\\' && !m.first[text[start]] {
			continue
		}
		hits = m.from(&c, start, hits)
		if budget < 0 {
			return nil, errWire
		}
	}
	return hits, nil
}

// Layer 0 is the raw text, which the engine scans itself. A deeper layer
// differs only after its input reveals a backslash.
func (m *matcher) from(c *cursor, start int, hits []escapedMatch) []escapedMatch {
	text := c.raw.text
	for _, collapse := range m.modes {
		for depth := 0; ; depth++ {
			value, end, backslash := m.walk(c.at(start, depth), collapse)
			if depth > 0 && value != "" && text[start:end] != value {
				hits = append(hits, escapedMatch{value, ambiguousStart(text, start, depth), end})
			}
			if !backslash {
				break
			}
		}
	}
	return hits
}

// One raw reader and its decoders, reused for every offset.
type cursor struct {
	layers []layer
	raw    rawText
}

func (c *cursor) at(start, depth int) source {
	c.raw.pos = start
	var src source = &c.raw
	if depth > len(c.layers) {
		c.layers = append(c.layers, layer{})
	}
	for i := range depth {
		c.layers[i] = layer{src: src, unit: c.layers[i].unit[:0]}
		src = &c.layers[i]
	}
	return src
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
func (m *matcher) walk(src source, collapse bool) (string, int, bool) {
	n := &m.root
	value, end, backslash, space := "", 0, false, false
	for {
		b, unitEnd, ok := src.read()
		if !ok {
			return value, end, backslash
		}
		backslash = backslash || b == '\\'
		if collapse {
			if isASCIISpace(b) {
				if space {
					continue
				}
				b = ' '
			}
			space = b == ' '
		}
		if n = n.next[b]; n == nil {
			return value, end, backslash
		}
		if n.end && (!collapse || n.name) {
			value, end = n.value, unitEnd
		}
	}
}

func isASCIISpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f' || b == '\v'
}

// read returns a decoded byte and the raw offset just after the unit that
// produced it; ok is false at the end or on invalid string content.
type source interface {
	read() (b byte, end int, ok bool)
}

type rawText struct {
	budget *int
	text   string
	pos    int
}

func (r *rawText) read() (byte, int, bool) {
	if r.pos >= len(r.text) {
		return 0, 0, false
	}
	*r.budget--
	r.pos++
	return r.text[r.pos-1], r.pos, *r.budget >= 0
}

type layer struct {
	src  source
	unit []byte
	end  int
}

func (l *layer) read() (byte, int, bool) {
	if len(l.unit) == 0 && !l.decode() {
		return 0, 0, false
	}
	b := l.unit[0]
	l.unit = l.unit[1:]
	return b, l.end, true
}

func (l *layer) decode() bool {
	b, end, ok := l.src.read()
	if !ok || b == '"' || b < 0x20 {
		return false
	}
	l.end = end
	if b != '\\' {
		l.unit = append(l.unit[:0], b)
		return true
	}
	if b, l.end, ok = l.src.read(); !ok {
		return false
	}
	if c, known := simpleEscapes[b]; known {
		l.unit = append(l.unit[:0], c)
		return true
	}
	if b != 'u' {
		return false
	}
	r, ok := l.hex()
	if ok && utf16.IsSurrogate(r) {
		low := rune(-1)
		if next, _, more := l.src.read(); more && next == '\\' {
			if u, _, marker := l.src.read(); marker && u == 'u' {
				low, ok = l.hex()
			}
		}
		r = utf16.DecodeRune(r, low)
		ok = ok && r != utf8.RuneError
	}
	l.unit = utf8.AppendRune(l.unit[:0], r)
	return ok
}

var simpleEscapes = map[byte]byte{'"': '"', '\\': '\\', '/': '/', 'b': '\b', 'f': '\f', 'n': '\n', 'r': '\r', 't': '\t'}

func (l *layer) hex() (rune, bool) {
	var digits [4]byte
	for i := range digits {
		b, end, ok := l.src.read()
		if !ok {
			return 0, false
		}
		digits[i], l.end = b, end
	}
	v, err := strconv.ParseUint(string(digits[:]), 16, 16)
	return rune(v), err == nil
}
