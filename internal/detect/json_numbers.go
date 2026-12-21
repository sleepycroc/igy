package detect

import (
	"cmp"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
)

// JSONNumber recognizes a complete numeric token without converting it
// to a machine number or normalizing its sign, fraction or exponent.
func JSONNumber(text string) bool {
	return text != "" && (text[0] == '-' || text[0] >= '0' && text[0] <= '9') && json.Valid([]byte(text))
}

// Locate complete scalar slots even in JSON embedded in logs. The JSON
// decoder, not an identifier pattern, decides whether a token is a number.
const jsonSpace = `(?:[ \t\r\n]|\\+[trn])*`

var scalarSlot = regexp.MustCompile(`(?:^|[\[:,])` + jsonSpace + `(-?[0-9][0-9.eE+-]*)` + jsonSpace)

func (s *scan) hideNumbers() {
	var shadow []byte
	for _, bounds := range scalarSlot.FindAllStringSubmatchIndex(s.text, -1) {
		start, end := bounds[2], bounds[3]
		rest := s.text[bounds[1]:]
		if rest != "" && !strings.ContainsAny(rest[:1], ",]}") {
			continue
		}
		if !JSONNumber(s.text[start:end]) {
			continue
		}
		if shadow == nil {
			shadow = []byte(s.text)
		}
		clear(shadow[start:end])
		s.numbers = append(s.numbers, span{start, end})
	}
	if shadow != nil {
		s.text = string(shadow)
	}
}

// Registrations still see the original bytes, including opaque values
// spanning a record. Inside one number only the entire literal can match.
func (s *scan) partialNumber(pos span) bool {
	i, _ := slices.BinarySearchFunc(s.numbers, pos.End, func(n span, end int) int {
		return cmp.Compare(n.End, end)
	})
	return i < len(s.numbers) && s.numbers[i].Start <= pos.Start && s.numbers[i] != pos
}
