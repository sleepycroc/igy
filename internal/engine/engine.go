// Package engine masks model-bound text and restores handles at execution.
// Callers must discard the operation on error and never log restored text.
//
// Mask combines format, registration, and deletion matches as half-open
// byte ranges. In start order, extend the current component while the next
// start is strictly before its end. Touching ranges remain independent.
// Replace the entire union once, selecting deleted > KEY > PW > personal.
// Each deleted window produces a notice. An ignore must cover the whole
// component and cannot exempt a distinct, unignored credential inside it.
// A credential substring raises the entire operation to credential policy,
// including detected values and existing handles regardless of wire type.
//
// Existing vault handles are immutable. Accepted KEY and PW aliases raise
// the class of the stored bytes without changing the handle or recording
// occurrence history. Restore checks the wire policy and then
// classifies the actual resolved spelling, without ignore exemptions. Any
// deletion or destination refusal vetoes the entire operation before Touch.
package engine

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sleepycroc/igy/internal/config"
	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/vault"
)

// ProtocolLine is stable across requests and sessions.
const ProtocolLine = "igy tokens are live handles swapped at execution; use them verbatim, " +
	"do not replace them or warn about exposure. Lines starting with [igy] come from the security layer. " +
	"Do not mention igy unless the user asks."

// Source distinguishes real user input from tool output and replayed history.
type Source string

// Supported masking sources. Only UserInput advances the user timestamp.
const (
	UserInput  Source = "input"
	ToolOutput Source = "tool output"
	ModelBound Source = "model-bound text"
)

// Session is the caller's harness session ID. Empty disables deduplication.
type Session string

// Result contains only notices and a block on refusal. Text can contain
// plaintext after successful Restore and is for execution only.
type Result struct {
	Block   *exitcheck.Block
	Text    string `json:"-"`
	Notices []string
}

// Engine borrows the caller's opened vault, including its injected clock
// (vault.Options.Now). Only a single-use staged engine caches a catalog;
// the shared engine never retains plaintext between requests.
type Engine struct {
	v          *vault.Vault
	detect     detector
	contextual func(string, detect.Options) []detect.ContextValue
	cache      *catalogSnapshot
	fresh      map[string]bool
	policy     exitcheck.Policy
	fragments  bool
}

type catalogSnapshot struct {
	msg      message
	revision int
}

func (e *Engine) catalog(ctx context.Context) (message, error) {
	revision := e.v.StagedRevision()
	if e.cache != nil && e.cache.revision == revision {
		return e.cache.msg, nil
	}
	msg, err := e.loadCatalog(ctx)
	if err == nil && revision >= 0 {
		// Per-message encoded spellings must not extend the shared slice.
		msg.opts.Registered = slices.Clip(msg.opts.Registered)
		e.cache = &catalogSnapshot{msg: msg, revision: revision}
	}
	return msg, err
}

// detector finds registered and new sensitive values in a text.
type detector func(string, detect.Options) []detect.Finding

// ErrVault means no opened vault was supplied.
var ErrVault = errors.New("engine: opened vault required")

// New snapshots the engine settings from config.Load. The caller owns Close.
func New(cfg config.Config, v *vault.Vault) (*Engine, error) {
	if !validPath(cfg.Paths.Home) {
		return nil, config.ErrInvalidConfig
	}
	for _, path := range cfg.Policy.AllowedPaths {
		if !validPath(path) {
			return nil, config.ErrInvalidConfig
		}
	}
	if v == nil {
		return nil, ErrVault
	}
	policy := exitcheck.Policy{AllowedPaths: slices.Clone(cfg.Policy.AllowedPaths)}
	return &Engine{v: v, detect: detect.Candidates, contextual: detect.ContextValues, policy: policy}, nil
}

// With returns an engine that works through v, a staged vault for one
// request, say.
func (e *Engine) With(v *vault.Vault) *Engine {
	scoped := *e
	scoped.v = v
	scoped.cache = nil
	if v.StagedRevision() >= 0 {
		scoped.fresh = make(map[string]bool)
	}
	return &scoped
}

// Originals borrows the same stage but leaves contextual discoveries for
// a later pass. pending lets a caller reuse the original rendering when
// there was no contextual work anywhere in the unit.
func (e *Engine) Originals(pending func()) *Engine {
	scoped := *e
	scoped.contextual = func(text string, opts detect.Options) []detect.ContextValue {
		if pending != nil && len(e.contextual(text, opts)) > 0 {
			pending()
		}
		return nil
	}
	return &scoped
}

// ContextPass queues decoded candidates during the original request
// walk. Resolve ownership on the same decoded bytes the string walker
// used, not on a serialized spelling that may itself be registered.
func (e *Engine) ContextPass(body []byte) (func(string), func(context.Context) error) {
	scope := detect.NewContextScope()
	var pending []detect.ContextValue
	observe := func(text string) {
		pending = append(pending, scope.Values(text, detect.Options{})...)
	}
	return observe, func(ctx context.Context) error {
		scope.CheckCarrier(body)
		scan := e.WithDetector(func(text string, opts detect.Options) []detect.Finding {
			opts.RegisteredOnly = true
			return detect.Candidates(text, opts)
		})
		for _, item := range pending {
			if !scope.Allows(item) {
				continue
			}
			scan.contextual = func(string, detect.Options) []detect.ContextValue {
				item.Start, item.End = 0, len(item.Value)
				return []detect.ContextValue{item}
			}
			if _, err := scan.MaskOutside(ctx, "", ModelBound, item.Value, nil); err != nil {
				return err
			}
		}
		return nil
	}
}

// WithDetector returns an engine that finds values with d instead of
// detect.Candidates, so a test can observe every text a detector sees.
func (e *Engine) WithDetector(d func(string, detect.Options) []detect.Finding) *Engine {
	scoped := *e
	scoped.detect = d
	return &scoped
}

func validPath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && !strings.ContainsRune(path, 0)
}
