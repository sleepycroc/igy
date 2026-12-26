package engine

import (
	"context"
	"strings"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/exitcheck"
)

// Any prompt may be echoed as a command. A credential handle changes
// operation-wide placeholder evidence, even when the filler is elsewhere.
// Preview with the real checker, without Restore's touches or notifications.
func (e *Engine) commandSafe(ctx context.Context, msg message, hits []detect.Finding) []detect.Finding {
	if len(hits) == 0 {
		return nil
	}
	dst := exitcheck.Command{}
	checker := e.checker(dst)
	original, before := checker.Check(ctx, dst, msg.text)
	keepsDecision := func(selected []detect.Finding) bool {
		parts := make([]string, 0, 2*len(selected)+1)
		start := 0
		for _, hit := range selected {
			parts = append(parts, msg.text[start:hit.Start], msg.replay[msg.text[hit.Start:hit.End]])
			start = hit.End
		}
		result, after := checker.Check(ctx, dst, strings.Join(append(parts, msg.text[start:]), ""))
		if before != nil {
			return after != nil && before.Reason == after.Reason
		}
		return after == nil && result.Text == original.Text
	}
	if keepsDecision(hits) {
		return hits
	}
	var safe []detect.Finding
	for _, hit := range hits {
		if keepsDecision(append(safe, hit)) {
			safe = append(safe, hit)
		}
	}
	return safe
}

// Serialized function arguments are structured data. Only a command
// value is a command boundary; test its verdict separately from siblings.
func (e *Engine) argumentHits(ctx context.Context, msg message) []detect.Finding {
	if len(msg.scoped) == 0 {
		return nil
	}
	fields := detect.Arguments.StringFields([]byte(msg.text))
	var found []detect.Finding
	for _, p := range detect.JSONStrings.FindAllStringIndex(msg.text, -1) {
		if fields[p[1]] != detect.Command {
			continue
		}
		child := msg
		raw := msg.text[p[0]+1 : p[1]-1]
		child.text = raw
		var source func(int) int
		if strings.Contains(raw, `\`) {
			for decoded, offsets := range exitcheck.DecodedViews(raw) {
				child.text, source = decoded, offsets
				break
			}
		}
		for _, hit := range e.contextReplay(ctx, child) {
			if source != nil {
				value := child.text[hit.Start:hit.End]
				hit.Start, hit.End = source(hit.Start), source(hit.End)
				if raw[hit.Start:hit.End] != value {
					continue
				}
			}
			hit.Start += p[0] + 1
			hit.End += p[0] + 1
			found = append(found, hit)
		}
	}
	return found
}
