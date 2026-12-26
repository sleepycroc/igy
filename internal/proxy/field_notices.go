package proxy

import (
	"cmp"
	"slices"
	"strings"

	"github.com/sleepycroc/igy/internal/token"
)

// The fragment and complete-field passes contribute to one field. Keep
// the original wire order: masks in source order, then token information.
func orderFieldNotices(text string, groups ...[]string) {
	order := make(map[string]int)
	for _, span := range token.Scan(text) {
		h := text[span.Start:span.End]
		if _, seen := order[h]; !seen {
			order[h] = span.Start
		}
	}
	rank := func(line string) int {
		spans := token.Scan(line)
		if len(spans) == 0 {
			return -1
		}
		pos := order[line[spans[0].Start:spans[0].End]]
		if strings.HasPrefix(line, "[igy] token info:") {
			pos += len(text)
		}
		return pos
	}
	for _, lines := range groups {
		slices.SortStableFunc(lines, func(a, b string) int { return cmp.Compare(rank(a), rank(b)) })
	}
}
