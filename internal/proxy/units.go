package proxy

import (
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

// One decoded character; size 0 marks the end or invalid string content.
type unit struct {
	end   int
	size  int
	bytes [utf8.UTFMax]byte
}

// Decoding from a raw offset is the same whatever precedes it, so each
// deeper layer's unit at an offset is computed once and shared by every
// walk. A first-layer unit reads at most 12 raw bytes and is not stored.
type units struct {
	text   string
	memo   []map[int]unit
	budget int
}

func (d *units) at(depth, pos int) unit {
	switch depth {
	case 0:
		return d.raw(pos)
	case 1:
		return d.decode(depth, pos)
	}
	for len(d.memo) < depth-1 {
		d.memo = append(d.memo, make(map[int]unit))
	}
	if u, ok := d.memo[depth-2][pos]; ok {
		return u
	}
	if d.budget--; d.budget < 0 {
		return unit{}
	}
	u := d.decode(depth, pos)
	d.memo[depth-2][pos] = u
	return u
}

func (d *units) raw(pos int) unit {
	var u unit
	if pos < len(d.text) {
		_, size := utf8.DecodeRuneInString(d.text[pos:])
		u.size = copy(u.bytes[:], d.text[pos:pos+size])
		u.end = pos + size
	}
	return u
}

func (d *units) decode(depth, pos int) unit {
	first := d.at(depth-1, pos)
	switch {
	case first.size != 1:
		return first
	case first.bytes[0] == '"' || first.bytes[0] < 0x20:
		return unit{}
	case first.bytes[0] != '\\':
		return first
	}
	letter := d.at(depth-1, first.end)
	if c, known := simpleEscapes[letter.bytes[0]]; known && letter.size == 1 {
		return unit{end: letter.end, size: 1, bytes: [utf8.UTFMax]byte{c}}
	}
	if letter.size != 1 || letter.bytes[0] != 'u' {
		return unit{}
	}
	return d.unicode(depth-1, letter.end)
}

// A \u escape on the layer above depth, after its "\u"; a surrogate pair
// is one character.
func (d *units) unicode(depth, pos int) unit {
	r, end, ok := d.hex(depth, pos)
	if ok && utf16.IsSurrogate(r) {
		low := rune(-1)
		if slash := d.at(depth, end); slash.size == 1 && slash.bytes[0] == '\\' {
			if u := d.at(depth, slash.end); u.size == 1 && u.bytes[0] == 'u' {
				low, end, ok = d.hex(depth, u.end)
			}
		}
		r = utf16.DecodeRune(r, low)
		ok = ok && r != utf8.RuneError
	}
	if !ok {
		return unit{}
	}
	out := unit{end: end}
	out.size = utf8.EncodeRune(out.bytes[:], r)
	return out
}

var simpleEscapes = map[byte]byte{'"': '"', '\\': '\\', '/': '/', 'b': '\b', 'f': '\f', 'n': '\n', 'r': '\r', 't': '\t'}

func (d *units) hex(depth, pos int) (rune, int, bool) {
	var digits [4]byte
	for i := range digits {
		u := d.at(depth, pos)
		if u.size != 1 {
			return 0, pos, false
		}
		digits[i], pos = u.bytes[0], u.end
	}
	v, err := strconv.ParseUint(string(digits[:]), 16, 16)
	return rune(v), pos, err == nil
}
