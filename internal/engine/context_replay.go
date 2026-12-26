package engine

import (
	"context"
	"slices"
	"strings"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

// Fragments leaves context-origin replay to the caller's complete field.
// Decoded children and member names lack the original spelling and bounds.
func (e *Engine) Fragments() *Engine {
	scan := *e
	scan.fragments = true
	return &scan
}

// ReplayContext applies only scoped registrations to a complete field
// after the proxy's normal masking walk. Never inspect a handle's label.
func (e *Engine) ReplayContext(ctx context.Context, session Session, text string) (Result, error) {
	msg, err := e.catalog(ctx)
	if err != nil {
		return Result{}, err
	}
	msg.text, msg.session, msg.source = text, session, ModelBound
	hits := e.contextReplay(msg)
	if len(hits) == 0 {
		return Result{Text: text}, nil
	}
	handles := token.Scan(text)
	var spans []match
	for _, hit := range hits {
		if overlapsHandle(handles, hit) {
			continue
		}
		m, classifyErr := e.classify(ctx, msg, hit)
		if classifyErr != nil {
			return Result{}, classifyErr
		}
		spans = append(spans, m)
	}
	return e.render(ctx, msg, merge(spans))
}

// Only match original bytes here. The ordinary registration path also
// searches aliases, decoded views and normalized forms, all inappropriate
// for a value inferred from a credential position.
func (e *Engine) contextReplay(msg message) []detect.Finding {
	if len(msg.scoped) == 0 {
		return nil
	}
	text := msg.text
	hits := detect.Candidates(text, detect.Options{RegisteredOnly: true, Registered: msg.scoped})
	if len(hits) == 0 {
		return nil
	}
	var regions []vault.Span
	if strings.ContainsAny(text, `[{"`) {
		detect.ContextRegions(text, func(start, end int) {
			regions = append(regions, vault.Span{Start: start, End: end})
		})
		if len(regions) == 0 {
			return nil
		}
	}
	var escapes map[int]exitcheck.EscapeUnit
	if strings.Contains(text, `\`) {
		escapes = exitcheck.JSONEscapeUnits(text)
	}
	var sites []detect.ContextValue
	return slices.DeleteFunc(hits, func(hit detect.Finding) bool {
		start, end := hit.Start, hit.End
		if !withinRegion(regions, hit) || overlapsProtected(text, hit) {
			return true
		}
		_, left := escapes[start]
		_, right := escapes[end]
		if left || right {
			return true
		}
		if !detect.InsideWord(text, start, end) {
			return false
		}
		// First-use sites can abut Korean endings. Never extend that
		// exception to a bare copy or to a later request.
		if !e.fresh[text[start:end]] {
			return true
		}
		if sites == nil {
			sites = detect.ContextValues(text, detect.Options{})
		}
		return !slices.ContainsFunc(sites, func(v detect.ContextValue) bool {
			return v.Start == start && v.End == end
		})
	})
}

func withinRegion(regions []vault.Span, hit detect.Finding) bool {
	if len(regions) == 0 {
		return true
	}
	i, _ := slices.BinarySearchFunc(regions, hit.End, func(r vault.Span, end int) int {
		return r.End - end
	})
	return i < len(regions) && regions[i].Start <= hit.Start
}

func overlapsProtected(text string, hit detect.Finding) bool {
	for _, literal := range detect.ProtectedLiterals() {
		start := max(0, hit.Start-len(literal)+1)
		end := min(len(text), hit.End+len(literal)-1)
		if strings.Contains(text[start:end], literal) {
			return true
		}
	}
	return false
}
