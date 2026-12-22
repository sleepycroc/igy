package engine

import (
	"context"
	"maps"
	"slices"
	"strings"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/exitcheck"
)

// withSpellings registers each other spelling the store accepted for a
// live value that msg.text holds, raw or in a decoded view, so it is masked
// like the original: a spelling added later under the same handle, or a
// typed or numeric form. The catalog lists only originals; any text holding
// none of these spellings keeps the catalog as it is.
func (e *Engine) withSpellings(ctx context.Context, msg message) (message, error) {
	views := []string{msg.text}
	if strings.ContainsAny(msg.text, `\%`) {
		for text := range exitcheck.DecodedViews(msg.text) {
			views = append(views, text)
		}
	}
	has := func(list []detect.Registered, value string) bool {
		return slices.ContainsFunc(list, func(r detect.Registered) bool { return r.Normalized == value })
	}
	var found []detect.Registered
	for _, text := range views {
		spellings, err := e.v.ScanSpellings(ctx, text)
		if err != nil {
			return message{}, err
		}
		for _, s := range spellings {
			value := text[s.Start:s.End]
			if has(msg.opts.Registered, value) || has(found, value) {
				continue
			}
			found = append(found, detect.Registered{Type: detect.Kind(s.Type), Normalized: value})
		}
	}
	if len(found) == 0 {
		return msg, nil
	}
	msg.saved = maps.Clone(msg.saved)
	for _, r := range found {
		msg.saved[r.Normalized] = r.Type
	}
	msg.opts.Registered = slices.Concat(msg.opts.Registered, found)
	return msg, nil
}
