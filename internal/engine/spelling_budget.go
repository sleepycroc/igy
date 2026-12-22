package engine

import (
	"regexp"
	"strings"

	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

// Collapse repeated encodings of escape introducers in one pass. Otherwise
// a long %2525...31 chain could hide even the first digit at the limit.
var (
	percentLayers = regexp.MustCompile(`%(?:25)+`)
	slashLayers   = regexp.MustCompile(`\\(?:u005[cC])+`)
)

func (p *spellingPlan) atLimit(views map[string]bool) error {
	forms, err := p.index.Skeletons()
	if err != nil || len(forms) == 0 {
		return err
	}
	for view := range views {
		if possibleSpelling(view, forms) {
			return ErrUnsafeSpelling
		}
		compact := percentLayers.ReplaceAllString(view, "%")
		compact = slashLayers.ReplaceAllString(compact, `\`)
		if compact != view && possibleDecoded(compact, forms) {
			return ErrUnsafeSpelling
		}
	}
	return nil
}

// A compacted introducer may itself encode the other kind of escape.
// Inspect both intermediate and combined results without branching again.
func possibleDecoded(text string, forms []string) bool {
	for range 4 {
		last := text
		for next := range exitcheck.DecodeLayers(text) {
			if possibleSpelling(next, forms) {
				return true
			}
			if len(next) < len(last) {
				last = next
			}
		}
		if last == text {
			break
		}
		text = last
	}
	return false
}

func possibleSpelling(text string, forms []string) bool {
	matches := func(part string) bool {
		s := vault.SpellingSkeleton(part)
		for _, form := range forms {
			if strings.Contains(s, form) {
				return true
			}
		}
		return false
	}
	if strings.Contains(text, "⟦") {
		at := 0
		for _, h := range token.Scan(text) {
			if h.Err == nil {
				if matches(text[at:h.Start]) {
					return true
				}
				at = h.End
			}
		}
		text = text[at:]
	}
	return matches(text)
}
