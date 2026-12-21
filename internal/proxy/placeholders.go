package proxy

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"
)

// Placeholders are made only of supplementary private-use runes: a marker
// and sixteen hex digits. No detector reads them and a block is used only
// when none of its runes occurs in the text, raw or escaped.
const placeholderRunes = 17

func unused(s, lower string, base rune) bool {
	for r := base; r < base+placeholderRunes; r++ {
		_, low := utf16.EncodeRune(r)
		if strings.ContainsRune(s, r) || strings.Contains(lower, fmt.Sprintf("u%04x", low)) {
			return false
		}
	}
	return true
}

// A saved value that matches only by reading igy's own placeholder never
// counts: such a block is replaced by the next one.
func (d *numericDoc) matchesNoPlaceholder(m *matcher) (bool, error) {
	hits, err := m.find(d.text, true)
	if err != nil {
		return false, err
	}
	for _, hit := range hits {
		for _, r := range d.text[hit.start:hit.end] {
			if r >= d.base && r < d.base+placeholderRunes {
				return false, nil
			}
		}
	}
	return true, nil
}

func (d *numericDoc) placeholder(i int) string {
	runes := []rune{d.base}
	for _, digit := range strconv.FormatInt(int64(i), 16) {
		offset := digit - '0'
		if digit >= 'a' {
			offset = digit - 'a' + 10
		}
		runes = append(runes, d.base+1+offset)
	}
	return string(append(runes, d.base))
}

const hexDigits = "0123456789abcdef"

func (d *numericDoc) index(content string) (int, bool) {
	runes := []rune(content)
	if len(runes) < 3 || runes[0] != d.base || runes[len(runes)-1] != d.base {
		return 0, false
	}
	var digits strings.Builder
	for _, r := range runes[1 : len(runes)-1] {
		if r <= d.base || r >= d.base+placeholderRunes {
			return 0, false
		}
		_ = digits.WriteByte(hexDigits[r-d.base-1])
	}
	i, err := strconv.ParseInt(digits.String(), 16, 0)
	if err != nil || i < 0 || int(i) >= len(d.numbers) || d.placeholder(int(i)) != content {
		return 0, false
	}
	return int(i), true
}
