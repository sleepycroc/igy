package detect

import (
	"cmp"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// JSONNumber recognizes a complete numeric token without converting it
// to a machine number or normalizing its sign, fraction or exponent.
func JSONNumber(text string) bool {
	return text != "" && (text[0] == '-' || text[0] >= '0' && text[0] <= '9') && json.Valid([]byte(text))
}

var numberRun = regexp.MustCompile(`-?[0-9]+(?:\.[0-9]+)?(?:[Ee][+-]?[0-9]+)?`)

// NumberRuns returns byte ranges in decoded text. Exact-alias lookup and
// numeric slot recognition must agree on the extent of each literal.
func NumberRuns(text string) [][]int {
	return numberRun.FindAllStringIndex(text, -1)
}

// NumberSlots returns complete numeric values embedded in objects and
// arrays. With standalone, a whole scalar is also protected from discovery.
func NumberSlots(text string, standalone bool) [][]int {
	runs := NumberRuns(text)
	return slices.DeleteFunc(runs, func(bounds []int) bool {
		left := strings.TrimRightFunc(text[:bounds[0]], unicode.IsSpace)
		right := strings.TrimLeftFunc(text[bounds[1]:], unicode.IsSpace)
		if left == "" && right == "" {
			return !standalone || !JSONNumber(text[bounds[0]:bounds[1]])
		}
		return left == "" || !strings.ContainsAny(left[len(left)-1:], "[:,") ||
			right == "" || !strings.ContainsAny(right[:1], ",]}") ||
			!JSONNumber(text[bounds[0]:bounds[1]])
	})
}

func (s *scan) hideNumbers() {
	var shadow []byte
	for _, bounds := range NumberSlots(s.text, true) {
		start, end := bounds[0], bounds[1]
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
