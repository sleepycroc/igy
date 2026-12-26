package engine

import (
	"context"
	"fmt"
	"strings"

	"github.com/sleepycroc/igy/internal/detect"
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

func (e *Engine) checker(dst exitcheck.Destination) exitcheck.Checker {
	return exitcheck.Checker{Resolver: resolver{e.v}, Policy: e.policy, Inspect: e.inspector(dst)}
}

// Restore checks an entire execution boundary. A non-nil Block or error
// forbids execution. These notices always repeat, regardless of session.
func (e *Engine) Restore(ctx context.Context, _ Session, dst exitcheck.Destination, text string) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	checker := e.checker(dst)
	checked, blocks := checker.CheckAll(ctx, dst, text)
	if len(blocks) != 0 {
		result := Result{Block: &blocks[0], Notices: make([]string, len(blocks))}
		for i := range blocks {
			b := &blocks[i]
			if b.Reason == exitcheck.NearMiss && text[b.Start:b.End] == DeletedMarker {
				b.Reason = exitcheck.Tombstone
				b.Guidance = "Request a new token."
				b.Candidates = nil
				result.Notices[i] = deletedNotice
			} else {
				result.Notices[i] = blockedNotice(b)
			}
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

// Keep the catalog local to one synchronous CheckAll. The vault supplies
// the bytes to inspect; a normalized input alias can have different bytes.
func (e *Engine) inspector(dst exitcheck.Destination) func(context.Context, exitcheck.Value) *exitcheck.Block {
	var msg message
	return func(ctx context.Context, value exitcheck.Value) *exitcheck.Block {
		var err error
		if msg.metadata == nil {
			msg, err = e.catalog(ctx)
			if err != nil {
				return &exitcheck.Block{Reason: exitcheck.Unavailable, Guidance: "Check vault access before retrying."}
			}
		}
		msg.text = string(value)
		spans, err := e.components(ctx, msg)
		if err != nil {
			return &exitcheck.Block{Reason: exitcheck.Unavailable, Guidance: "Check vault access before retrying."}
		}
		var strictest detect.Kind
		for _, span := range spans {
			if span.denials > 0 {
				return &exitcheck.Block{
					Reason: exitcheck.Tombstone, Guidance: "Value contains deleted data. Request a new token.",
				}
			}
			if priority(span.Type) > priority(strictest) {
				strictest = span.Type
			}
		}
		if priority(strictest) > 0 {
			return e.policy.Check(dst, token.Type(strictest))
		}
		return nil
	}
}
