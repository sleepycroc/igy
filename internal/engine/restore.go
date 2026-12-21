package engine

import (
	"context"
	"fmt"
	"strings"

	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

type resolver struct{ v *vault.Vault }

func (r resolver) Resolve(ctx context.Context, t token.Token) (exitcheck.Resolution, error) {
	res, err := r.v.Resolve(ctx, token.Format(t))
	if err != nil {
		return nil, err
	}
	switch res.Status {
	case vault.Live:
		return exitcheck.Value(res.Value), nil
	case vault.Deleted:
		return exitcheck.Deleted{}, nil
	case vault.Unknown:
		return exitcheck.Unknown{}, nil
	}
	return nil, vault.ErrSchema
}

func (r resolver) Candidates(ctx context.Context, kind token.Type, provider string) ([]token.Token, error) {
	list, err := r.v.List(ctx)
	if err != nil {
		return nil, err
	}
	var candidates []token.Token
	for _, m := range list {
		if !m.DeletedAt.IsZero() || kind != "" && m.Type != kind ||
			provider != "" && !strings.EqualFold(provider, m.Provider) {
			continue
		}
		t, parseErr := token.Parse(m.Token)
		if parseErr != nil {
			return nil, parseErr
		}
		candidates = append(candidates, t)
	}
	return candidates, nil
}

// Restore checks an entire execution boundary. A non-nil Block or error
// forbids execution. These notices always repeat, regardless of session.
func (e *Engine) Restore(ctx context.Context, _ Session, dst exitcheck.Destination, text string) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	checker := exitcheck.Checker{Resolver: resolver{e.v}, Policy: e.policy}
	checked, block := checker.Check(ctx, dst, text)
	if block != nil {
		result := Result{Block: block}
		// Check reports only the first offense. Collect subsequent notices
		// without releasing or recording any partial restoration.
		for b := block; b != nil; {
			if b.Reason == exitcheck.NearMiss && text[b.Start:b.End] == DeletedMarker {
				b.Reason = exitcheck.Tombstone
				b.Guidance = "Request a new token."
				b.Candidates = nil
				result.Notices = append(result.Notices, deletedNotice)
			} else {
				result.Notices = append(result.Notices, blockedNotice(b))
			}
			if b.Reason == exitcheck.Unavailable || b.End <= 0 || b.End == len(text) {
				break
			}
			text = text[b.End:]
			_, b = checker.Check(ctx, dst, text)
		}
		return result, nil
	}
	notices := make([]string, 0, len(checked.Restored))
	for _, t := range checked.Restored {
		handle := token.Format(t)
		if err := e.v.Touch(ctx, handle, vault.AIOutput); err != nil {
			return Result{}, fmt.Errorf("record AI output: %w", err)
		}
		notices = append(notices, "[igy] restored: "+handle+" was replaced with the real value for this run")
	}
	return Result{Text: checked.Text, Notices: notices}, nil
}
