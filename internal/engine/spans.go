package engine

import (
	"cmp"
	"context"
	"slices"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

type match struct {
	detect.Finding
	denials    int
	ignored    bool
	required   bool
	contextual bool
}

func (m match) visible() bool {
	return m.denials == 0 && m.ignored && !m.required
}

// Preserve the original field policy on existing matches. For a new
// credential the parser already identified the type (e.g. Bearer PW).
func (m *match) requireCredential(kind token.Type, original bool) {
	m.required = true
	if original {
		m.Type = detect.Kind(stricter(token.Type(m.Type), kind))
	}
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

// Exact aliases are raw byte windows only. Keep them out of the encoded
// spelling search and the restore inspector, which checks original bytes.
func (e *Engine) findings(ctx context.Context, msg message) ([]detect.Finding, error) {
	if msg.source == "" {
		// Execution policy still inspects the actual stored credential.
		msg.opts.Registered = append(msg.opts.Registered, msg.scoped...)
	}
	found, err := msg.candidates()
	if err != nil || msg.source == "" {
		return found, err
	}
	err = e.v.ScanAliases(ctx, msg.text, func(span vault.Span, handle string) {
		if msg.metadata[handle].Contextual {
			return
		}
		found = append(found, detect.Finding{
			Start: span.Start, End: span.End, Type: detect.Kind(msg.metadata[handle].Type), Registered: true,
		})
	})
	if err == nil && !e.fragments {
		found = detect.AddContext(msg.text, found, e.contextReplay(msg))
	}
	return found, err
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
	found, err := e.findings(ctx, msg)
	if err != nil {
		return nil, err
	}
	// Resolve the original detector, encoded registrations and aliases
	// first. Only new, non-overlapping credentials follow this boundary.
	original := len(found)
	var handles []token.Span
	if msg.source != "" {
		handles = slices.DeleteFunc(token.Scan(msg.text), func(span token.Span) bool {
			return span.Err != nil || !msg.metadata.live(span.Token)
		})
		found = e.addContext(msg, found, handles)
	}
	fields := exitcheck.ScanLiveFields(msg.text, msg.metadata.live)
	all := make([]match, 0, len(hits)+len(found))
	for i, f := range found {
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
		m.contextual = i >= original
		if kind := fields.Kind(f.Start); kind != "" {
			m.requireCredential(kind, i < original)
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

// Contextual ranges are byte-identical to the source. Only original
// detections may use the encoded alias table.
func (e *Engine) addContext(msg message, original []detect.Finding, handles []token.Span) []detect.Finding {
	values := e.contextual(msg.text, msg.opts)
	if len(values) == 0 {
		return original
	}
	extra := make([]detect.Finding, 0, len(values))
	for _, v := range values {
		if overlapsHandle(handles, v.Finding) {
			continue
		}
		extra = append(extra, v.Finding)
	}
	return detect.AddContext(msg.text, original, extra)
}

// A rewritten document can already contain the result of an inner scan.
// Never save that result inside a new contextual credential.
func overlapsHandle(handles []token.Span, f detect.Finding) bool {
	i, _ := slices.BinarySearchFunc(handles, f.Start+1, func(h token.Span, start int) int {
		return cmp.Compare(h.End, start)
	})
	return i < len(handles) && handles[i].Start < f.End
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
