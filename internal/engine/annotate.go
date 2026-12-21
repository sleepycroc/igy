package engine

import (
	"context"
	"fmt"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

// Annotate returns token-info lines for live handles and unconditional
// warnings for unusable handles. It never restores the input text.
func (e *Engine) Annotate(ctx context.Context, session Session, text string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	spans := token.Scan(text)
	lines := make([]string, 0, len(spans))
	for _, s := range spans {
		if s.Err != nil {
			line := "[igy] blocked: incorrect token spelling. Copy the exact registered token."
			if text[s.Start:s.End] == DeletedMarker {
				line = deletedNotice
			}
			lines = append(lines, line)
			continue
		}
		line, err := e.info(ctx, session, s.Token)
		if err != nil {
			return nil, fmt.Errorf("annotate token: %w", err)
		}
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines, nil
}

func (e *Engine) info(ctx context.Context, session Session, t token.Token) (string, error) {
	handle := token.Format(t)
	r, err := e.v.Resolve(ctx, handle)
	if err != nil {
		return "", err
	}
	switch r.Status {
	case vault.Unknown:
		return "[igy] blocked: unknown token. Request a registered token.", nil
	case vault.Deleted:
		return deletedNotice, nil
	case vault.Live:
	default:
		return "", vault.ErrSchema
	}
	first, err := e.v.FirstNotice(ctx, vault.Notice{Session: string(session), Token: handle, Kind: "info"})
	if err != nil || !first {
		return "", err
	}
	f := detect.Finding{Type: detect.Kind(t.Type())}
	if t.Type() == token.KEY {
		// Give even opaque keys a bounded match. The detector infers only
		// recognized providers and purposes; raw metadata is never printed.
		opts := detect.Options{
			Label:      t.Label(),
			Registered: []detect.Registered{{Type: detect.Key, Normalized: normalize(detect.Key, r.Value)}},
		}
		for _, key := range detect.Detect(r.Value, opts) {
			if key.Registered {
				f = key
				break
			}
		}
	}
	return "[igy] token info: " + handle + " = " + description(f) + keyStatus(f), nil
}
