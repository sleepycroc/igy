package detect

import (
	"strings"

	"github.com/sleepycroc/igy/internal/exitcheck"
)

// ContextValue binds a complete source range to its decoded spelling.
// The latter is private to the discovery pass, never part of a notice.
type ContextValue struct {
	Value string `json:"-"`
	Finding
}

// ContextValues discovers only in decoded string leaves and plain text.
// Non-string JSON scalars participate solely in the collision check.
func ContextValues(text string, opts Options) []ContextValue {
	if opts.RegisteredOnly {
		return nil
	}
	var result []ContextValue
	for _, leaf := range exitcheck.TextViews(text) {
		value := leaf.Text()
		for _, hit := range leafContext(leaf, opts) {
			secret := value[hit.Start:hit.End]
			if leaf.Collides(secret) || !content.MatchString(secret) {
				continue
			}
			start, end, ok := leaf.Range(hit.Start, hit.End)
			if !ok {
				continue
			}
			hit.Start, hit.End = start, end
			result = append(result, ContextValue{secret, hit})
		}
	}
	return result
}

func leafContext(leaf exitcheck.JSONString, opts Options) []Finding {
	value := leaf.Text()
	if leaf.Depth == 0 {
		return plainContext(value, opts)
	}
	// A line-leading assignment inside a string is hidden from the
	// original whole-text detector by its enclosing JSON quotes.
	s := scan{text: value, opts: opts}
	for line := range strings.SplitSeq(value, "\n") {
		if assignment.MatchString(line) {
			s.keys()
			break
		}
	}
	if memberName.MatchString(leaf.Name) {
		site := passwordSite{syntax: memberValue, quote: '"'}
		if len(s.matches) == 0 && site.eligiblePassword(value, "") != "" {
			s.add(Password, span{0, len(value)}, generic)
		}
		return s.resolve()
	}
	return AddContext(value, s.resolve(), plainContext(value, opts))
}
