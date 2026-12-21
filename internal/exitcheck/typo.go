package exitcheck

import (
	"cmp"
	"context"
	"regexp"
	"slices"
	"strings"

	"github.com/sleepycroc/igy/internal/token"
)

// A bracketed wire type and colon are specific enough to block even outside
// assignments. Normalize the brackets for suggestions only, never for lookup.
var asciiHandle = regexp.MustCompile(`(?i)\[{1,2}((?:KEY|PW|PHONE|EMAIL|RRN|CARD|NAME):[^\[\]\r\n]*)\]{1,2}`)

func (c Checker) typo(ctx context.Context, raw, tail string) *Block {
	if c.Resolver == nil {
		return unavailable()
	}
	// Even the type or provider may have been mistyped.
	known, err := c.Resolver.Candidates(ctx, "", "")
	if err != nil {
		return unavailable()
	}
	b := &Block{Reason: NearMiss, Guidance: "Request the exact token and retry without editing it."}
	for _, t := range known {
		wire := token.Format(t)
		if raw == wire {
			// Exact body with ASCII brackets beats every one-edit match.
			b.Candidates = []token.Token{t}
			break
		}
		if width := splitWidth(raw, tail, wire); width > 0 || oneEdit(raw, wire) {
			b.End = max(b.End, width)
			b.Candidates = append(b.Candidates, t)
		}
	}
	switch len(b.Candidates) {
	case 0:
	case 1:
		b.Guidance = "Retry with the suggested token copied verbatim."
	default:
		b.Guidance = "Several tokens match. Confirm which candidate to use before retrying."
	}
	return b
}

// A substituted bracket can end Scan's span early. Check through the next
// closing bracket, but only within one extra rune of this candidate's size.
// Extend the offense range only when the whole spelling is one edit away.
func splitWidth(raw, tail, wire string) int {
	limit := len(wire) + 4 - len(raw)
	if limit < len("⟧") || len(tail) == 0 {
		return 0
	}
	before, _, found := strings.Cut(tail[:min(limit, len(tail))], "⟧")
	if !found {
		return 0
	}
	full := raw + before + "⟧"
	if oneEdit(full, wire) {
		return len(full)
	}
	return 0
}

// oneEdit accepts a single insertion, deletion, substitution or adjacent
// transposition. Bound the conversion of arbitrary malformed input by the
// canonical token length plus one UTF-8 character.
func oneEdit(raw, wire string) bool {
	if len(raw) > len(wire)+4 {
		return false
	}
	a, b := []rune(raw), []rune(wire)
	for len(a) > 0 && len(b) > 0 && a[0] == b[0] {
		a, b = a[1:], b[1:]
	}
	switch len(a) - len(b) {
	case 1:
		return slices.Equal(a[1:], b)
	case -1:
		return slices.Equal(a, b[1:])
	case 0:
		return len(a) > 0 && slices.Equal(a[1:], b[1:]) ||
			len(a) >= 2 && a[0] == b[1] && a[1] == b[0] && slices.Equal(a[2:], b[2:])
	default:
		return false
	}
}

func (c inspection) checkGap(ctx context.Context, text string, offset int) []Block {
	blocks := c.placeholders(ctx, text, offset)
	for _, m := range asciiHandle.FindAllStringSubmatchIndex(text, -1) {
		b := c.typo(ctx, "⟦"+strings.TrimSpace(text[m[2]:m[3]])+"⟧", "")
		b.Start, b.End = m[0], m[1]
		blocks = append(blocks, *b)
	}
	slices.SortFunc(blocks, func(a, b Block) int { return cmp.Compare(a.Start, b.Start) })
	ordered := blocks[:0]
	for _, b := range blocks {
		b.Start += offset
		b.End += offset
		// A placeholder inside an ASCII handle is part of that spelling.
		if len(ordered) == 0 || b.Start >= ordered[len(ordered)-1].End {
			ordered = append(ordered, b)
		}
	}
	return ordered
}
