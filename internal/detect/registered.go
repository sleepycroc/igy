package detect

import (
	"unicode"
	"unicode/utf8"
)

// Registered is a caller-normalized vault value. Empty patterns are ignored.
type Registered struct {
	Type       Kind
	Normalized string
}

// Aho-Corasick: fail points to the longest proper suffix in the trie;
// output skips directly to the next suffix that completes a pattern.
type node struct {
	next   map[byte]*node
	fail   *node
	output *node
	hits   []Registered
}

func build(values []Registered) *node {
	root := &node{}
	for _, value := range values {
		if value.Normalized == "" {
			continue
		}
		n := root
		for i := range len(value.Normalized) {
			c := value.Normalized[i]
			if n.next == nil {
				n.next = make(map[byte]*node)
			}
			if n.next[c] == nil {
				n.next[c] = &node{}
			}
			n = n.next[c]
		}
		n.hits = append(n.hits, value)
	}
	queue := []*node{root}
	for len(queue) != 0 {
		n := queue[0]
		queue = queue[1:]
		for c, child := range n.next {
			child.fail = root
			if n != root {
				child.fail = n.fail.step(c)
			}
			child.output = child.fail
			if len(child.output.hits) == 0 {
				child.output = child.output.output
			}
			queue = append(queue, child)
		}
	}
	return root
}

func (n *node) step(c byte) *node {
	for n.next[c] == nil && n.fail != nil {
		n = n.fail
	}
	if child := n.next[c]; child != nil {
		return child
	}
	return n
}

func (s *scan) registered() {
	if len(s.opts.Registered) == 0 {
		return
	}
	root := build(s.opts.Registered)
	// Only normalize bounded candidates, never a whole message as a phone
	// number: that would join unrelated digit runs and lose source offsets.
	if s.opts.Normalize != nil {
		known := make(map[Registered]bool, len(s.opts.Registered))
		for _, hit := range s.opts.Registered {
			known[hit] = true
		}
		var alternates []Registered
		for _, candidate := range s.matches {
			raw := s.text[candidate.Start:candidate.End]
			value := s.opts.Normalize(candidate.Type, raw)
			literal := Registered{Type: candidate.Type, Normalized: raw}
			if !known[literal] && value != "" && known[Registered{Type: candidate.Type, Normalized: value}] {
				known[literal] = true
				alternates = append(alternates, literal)
			}
		}
		// A bounded match identifies the spelling; its other literal
		// occurrences need not have detector boundaries, even earlier ones.
		if len(alternates) != 0 {
			s.search(build(alternates), s.text, nil)
		}
	}
	s.search(root, s.text, nil)
	for _, value := range s.opts.Registered {
		if value.Type == Name {
			text, offsets := collapseSpaces(s.text)
			s.search(root, text, offsets)
			break
		}
	}
}

func (s *scan) search(root *node, text string, offsets []int) {
	n := root
	for i := range len(text) {
		n = n.step(text[i])
		for out := n; out != nil; out = out.output {
			for _, hit := range out.hits {
				pos := span{i + 1 - len(hit.Normalized), i + 1}
				if offsets != nil {
					if hit.Type != Name {
						continue
					}
					pos = span{offsets[pos.Start], offsets[pos.End]}
				}
				s.add(hit.Type, pos, registered)
			}
		}
	}
}

// IsNameSpace reports whether r separates the parts of a Name; a run of
// such characters matches a single space in a saved Name.
func IsNameSpace(r rune) bool {
	return unicode.IsSpace(r)
}

// A name can span multiple fields. Preserve a byte boundary for each
// emitted byte, including multibyte characters adjacent to whitespace.
func collapseSpaces(text string) (string, []int) {
	b := make([]byte, 0, len(text))
	offsets := make([]int, 0, len(text)+1)
	space := false
	for i, r := range text {
		if IsNameSpace(r) {
			if !space {
				b = append(b, ' ')
				offsets = append(offsets, i)
			}
			space = true
			continue
		}
		space = false
		_, size := utf8.DecodeRuneInString(text[i:])
		b = append(b, text[i:i+size]...)
		for j := range size {
			offsets = append(offsets, i+j)
		}
	}
	return string(b), append(offsets, len(text))
}
