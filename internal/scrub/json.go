package scrub

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/token"
)

var errRecord = errors.New("invalid JSON record")

// A validated JSON string followed by a colon is a member name. Never
// serialize the enclosing object: duplicate keys, spacing and numbers matter.
func (j job) record(ctx context.Context, raw []byte) ([]byte, error) {
	return j.splice(ctx, raw, false)
}

// redact replaces each masked value with '*' bytes of its exact raw length,
// so a live rewrite that cannot fit the tokens still leaves no plaintext.
func (j job) redact(ctx context.Context, raw []byte) ([]byte, error) {
	return j.splice(ctx, raw, true)
}

func (j job) splice(ctx context.Context, raw []byte, fill bool) ([]byte, error) {
	if !json.Valid(raw) || !utf8.Valid(raw) {
		return nil, errRecord
	}
	var out []byte
	start := 0
	fields := j.root.StringFields(raw)
	for _, p := range detect.JSONStrings.FindAllIndex(raw, -1) {
		if bytes.HasPrefix(bytes.TrimLeft(raw[p[1]:], " \t\r\n"), []byte(":")) {
			continue
		}
		var value string
		lit := raw[p[0]:p[1]]
		if err := json.Unmarshal(lit, &value); err != nil {
			return nil, errRecord
		}
		masked, err := j.mask(ctx, value, fields[p[1]])
		if err != nil {
			return nil, err
		}
		if value == masked {
			continue
		}
		replacement, err := spliceString(lit, value, masked, fill)
		if err != nil {
			return nil, err
		}
		out = append(out, raw[start:p[0]]...)
		out = append(out, replacement...)
		start = p[1]
	}
	if start == 0 {
		return raw, nil
	}
	out = append(out, raw[start:]...)
	return out, nil
}

// Keep the original escape spelling of each unchanged part. Mask only inserts
// wire tokens (including the deletion marker); no JSON punctuation is inserted.
func spliceString(lit []byte, value, masked string, fill bool) ([]byte, error) {
	bounds := stringOffsets(lit)
	var out []byte
	out = append(out, '"')
	pos, last := 0, 0
	// covered is where the value replaced by the previous handle starts; it
	// ends where the next literal is found. -1 when nothing is pending.
	covered := -1
	pad := func(end int) {
		if covered >= 0 {
			out = append(out, bytes.Repeat([]byte{'*'}, bounds[end]-bounds[covered])...)
			covered = -1
		}
	}
	for _, span := range token.Scan(masked) {
		handle := masked[span.Start:span.End]
		if span.Err != nil && handle != engine.DeletedMarker {
			continue
		}
		literal := masked[last:span.Start]
		at := strings.Index(value[pos:], literal)
		if at < 0 {
			return nil, errRecord
		}
		pos += at
		pad(pos)
		out = append(out, lit[bounds[pos]:bounds[pos+len(literal)]]...)
		pos += len(literal)
		last = span.End
		if fill {
			covered = pos
			continue
		}
		// Tokens may include characters requiring string escaping.
		enc, err := json.Marshal(handle)
		if err != nil {
			return nil, err
		}
		out = append(out, enc[1:len(enc)-1]...)
	}
	tail := masked[last:]
	if !strings.HasSuffix(value[pos:], tail) {
		return nil, errRecord
	}
	end := len(value) - len(tail)
	pad(end)
	out = append(out, lit[bounds[end]:]...)
	return out, nil
}

// Map decoded UTF-8 byte boundaries back to offsets within a quoted literal.
func stringOffsets(lit []byte) []int {
	offsets := []int{1}
	for i := 1; i < len(lit)-1; {
		r, n := utf8.DecodeRune(lit[i:])
		width := n
		if r == '\\' {
			n = 2
			width = 1
			if lit[i+1] == 'u' {
				n = 6
				r = hexRune(lit[i+2 : i+6])
				if utf16.IsSurrogate(r) {
					r, n = surrogate(lit[i:], r)
				}
				width = utf8.RuneLen(r)
			}
		}
		for range width - 1 {
			offsets = append(offsets, i)
		}
		i += n
		offsets = append(offsets, i)
	}
	return offsets
}

func hexRune(s []byte) rune {
	var v rune
	for _, b := range s {
		v *= 16
		switch {
		case b >= 'a':
			v += rune(b - 'a' + 10)
		case b >= 'A':
			v += rune(b - 'A' + 10)
		default:
			v += rune(b - '0')
		}
	}
	return v
}

func surrogate(s []byte, r rune) (rune, int) {
	if len(s) >= 12 && s[6] == '\\' && s[7] == 'u' {
		if pair := utf16.DecodeRune(r, hexRune(s[8:12])); pair != utf8.RuneError {
			return pair, 12
		}
	}
	return utf8.RuneError, 6
}
