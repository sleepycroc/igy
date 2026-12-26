package engine

import (
	"context"
	"fmt"
	"strings"
)

func (e *Engine) render(ctx context.Context, msg message, spans []match) (Result, error) {
	parts := make([]string, 0, 2*len(spans)+1)
	var notices []string
	offset := 0
	for _, span := range spans {
		if span.visible() {
			continue
		}
		replacement, notice, replaceErr := e.replace(ctx, msg, span)
		if replaceErr != nil {
			return Result{}, fmt.Errorf("mask span: %w", replaceErr)
		}
		parts = append(parts, msg.text[offset:span.Start], replacement)
		offset = span.End
		if notice != "" {
			for range max(1, span.denials) {
				notices = append(notices, notice)
			}
		}
	}
	parts = append(parts, msg.text[offset:])
	return Result{Text: strings.Join(parts, ""), Notices: notices}, nil
}
