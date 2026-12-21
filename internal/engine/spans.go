package engine

import (
	"cmp"
	"slices"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

type match struct {
	detect.Finding
	denials int
}

type selection struct {
	denied map[vault.Span]bool
	found  []detect.Finding
}

func secret(kind detect.Kind) bool {
	return kind == detect.Key || kind == detect.Password
}

// Detect ranks registrations above format rules and longer registrations
// above shorter ones. Keep the two policy classes independent so a registered
// address cannot hide a registered key, and retain full format matches even
// when a shorter prefix was registered.
func findings(text string, opts detect.Options) []detect.Finding {
	var secrets, personal []detect.Registered
	for _, r := range opts.Registered {
		if secret(r.Type) {
			secrets = append(secrets, r)
		} else {
			personal = append(personal, r)
		}
	}
	var found []detect.Finding
	for _, group := range [][]detect.Registered{secrets, personal} {
		if len(group) == 0 {
			continue
		}
		for _, f := range detect.Detect(text, detect.Options{Registered: group, Normalize: opts.Normalize}) {
			if f.Registered {
				found = append(found, f)
			}
		}
	}
	found = append(found, detect.Detect(text, detect.Options{})...)
	slices.SortStableFunc(found, func(a, b detect.Finding) int {
		return cmp.Or(cmp.Compare(a.Start, b.Start), cmp.Compare(b.End, a.End))
	})
	return found
}

// A contained credential keeps its own handle and restore policy. Selecting
// the surrounding personal span instead could reuse an existing EMAIL token.
func separate(findings []detect.Finding) []detect.Finding {
	kept := make([]detect.Finding, 0, len(findings))
	next := 0
	for _, f := range findings {
		for next < len(findings) && (findings[next].Start < f.Start || !secret(findings[next].Type)) {
			next++
		}
		if !secret(f.Type) && next < len(findings) && findings[next].End <= f.End {
			continue
		}
		kept = append(kept, f)
	}
	return kept
}

// Redact the union of overlapping ranges. Never store a larger value
// containing a denial, or restore a crossing match as personal data.
func merge(denied map[vault.Span]bool, findings []detect.Finding, handles []token.Span) []match {
	all := make([]match, 0, len(denied)+len(findings))
	for d := range denied {
		all = append(all, match{Finding: detect.Finding{Start: d.Start, End: d.End}, denials: 1})
	}
	for _, f := range findings {
		// A registered word may also occur in an existing token label.
		for len(handles) > 0 && handles[0].End <= f.Start {
			handles = handles[1:]
		}
		if len(handles) > 0 && handles[0].Start <= f.Start && f.End <= handles[0].End && handles[0].Err == nil {
			continue
		}
		all = append(all, match{Finding: f})
	}
	slices.SortStableFunc(all, func(a, b match) int { return cmp.Compare(a.Start, b.Start) })
	merged := all[:0]
	for _, m := range all {
		last := len(merged) - 1
		if last >= 0 && merged[last].End > m.Start {
			if m.End > merged[last].End {
				merged[last].Finding = detect.Finding{Type: detect.Password, Start: merged[last].Start, End: m.End}
			}
			merged[last].denials += m.denials
		} else {
			merged = append(merged, m)
		}
	}
	return merged
}
