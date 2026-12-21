package engine

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

type match struct {
	detect.Finding
	denials  int
	ignored  bool
	required bool
}

func (m match) visible() bool {
	return m.denials == 0 && m.ignored && !m.required
}

func priority(kind detect.Kind) int {
	switch kind {
	case detect.Key:
		return 2
	case detect.Password:
		return 1
	case detect.Email, detect.Card, detect.Phone, detect.RRN, detect.Name:
		return 0
	}
	return -1 // Deleted windows have no detector kind and override all live matches.
}

func stricter(original, evidence token.Type) token.Type {
	if priority(detect.Kind(evidence)) > priority(detect.Kind(original)) {
		return evidence
	}
	return original
}

func (e *Engine) components(ctx context.Context, msg message) ([]match, error) {
	hits, err := e.v.ScanDeniedOccurrences(ctx, msg.text)
	if err != nil {
		return nil, err
	}
	denied := make(map[vault.Span]bool, len(hits))
	for _, d := range hits {
		denied[d] = true
	}
	found, err := msg.candidates()
	if err != nil {
		return nil, err
	}
	fields := exitcheck.ScanLiveFields(msg.text, msg.metadata.live)
	all := make([]match, 0, len(hits)+len(found))
	var handles []token.Span
	if msg.source != "" {
		handles = slices.DeleteFunc(token.Scan(msg.text), func(span token.Span) bool {
			return span.Err != nil || !msg.metadata.live(span.Token)
		})
	}
	for _, f := range slices.DeleteFunc(found, msg.numericControl) {
		if !f.Registered {
			f.Start = fields.ContentStart(f.Start)
			if f.Start >= f.End {
				continue
			}
		}
		if insideHandle(handles, f) {
			continue
		}
		window := vault.Span{Start: f.Start, End: f.End}
		if denied[window] {
			continue
		}
		m, classifyErr := e.classify(ctx, msg, f)
		if classifyErr != nil {
			return nil, classifyErr
		}
		if kind := fields.Kind(f.Start); kind != "" {
			m.Type = detect.Kind(stricter(token.Type(m.Type), kind))
			m.required = true
		}
		if m.denials != 0 {
			denied[window] = true
		} else {
			all = append(all, m)
		}
	}
	for d := range denied {
		all = append(all, match{Finding: detect.Finding{Start: d.Start, End: d.End}, denials: 1})
	}
	return merge(all), nil
}

// Serialized tool history is scanned as raw text before it is parsed.
// Apply the same saved-only rule to bare numeric scalars as the outer
// request walk, before a heuristic can create a permanent registration.
func (msg message) numericControl(f detect.Finding) bool {
	if msg.source != ModelBound || f.Registered || (f.Type != detect.RRN && f.Type != detect.Card) {
		return false
	}
	if strings.Trim(msg.text[f.Start:f.End], "0123456789") != "" {
		return false
	}
	left := strings.TrimRight(msg.text[:f.Start], " \t\r\n")
	right := strings.TrimLeft(msg.text[f.End:], " \t\r\n")
	if left == "" || right == "" {
		return left == "" && right == "" && f.Type == detect.RRN
	}
	return strings.ContainsAny(left[len(left)-1:], ":[,") && strings.ContainsAny(right[:1], ",]}")
}

// Candidates are in discovery order, not source order. Only live vault
// handles protect their labels from being masked again on history replay.
func insideHandle(handles []token.Span, f detect.Finding) bool {
	i, _ := slices.BinarySearchFunc(handles, f.End, func(h token.Span, end int) int {
		return cmp.Compare(h.End, end)
	})
	return i < len(handles) && handles[i].Start <= f.Start
}

func (e *Engine) classify(ctx context.Context, msg message, f detect.Finding) (match, error) {
	value := msg.value(f)
	kind := token.Type(f.Type)
	denied, err := e.v.Denied(ctx, kind, value)
	if err != nil {
		return match{}, err
	}
	if denied {
		return match{Finding: f, denials: 1}, nil
	}
	m := match{Finding: f}
	if msg.source != "" {
		ignored, ignoreErr := e.v.Ignored(ctx, kind, value)
		if ignoreErr != nil {
			return match{}, ignoreErr
		}
		m.ignored = ignored || msg.ignored[value]
		m.required = !m.ignored && priority(f.Type) > 0
	}
	return m, nil
}

func merge(all []match) []match {
	slices.SortStableFunc(all, func(a, b match) int {
		return cmp.Or(cmp.Compare(a.Start, b.Start), cmp.Compare(b.End, a.End))
	})
	merged := all[:0]
	for _, m := range all {
		last := len(merged) - 1
		if last < 0 || merged[last].End <= m.Start {
			merged = append(merged, m)
			continue
		}
		group := &merged[last]
		start, end := group.Start, max(group.End, m.End)
		// A prefix exemption expires if a later overlap extends the union.
		group.ignored = (group.ignored && group.End == end) || (m.ignored && m.Start == start && m.End == end)
		group.required = group.required || m.required
		group.denials += m.denials
		if priority(m.Type) > priority(group.Type) {
			group.Finding = m.Finding
		}
		group.Start, group.End = start, end
	}
	return merged
}
