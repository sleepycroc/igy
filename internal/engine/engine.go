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
	"errors"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sleepycroc/igy/internal/config"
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
	// Decoded and SavedText receive decoded model text, with and without
	// discovery respectively. Both report replacements in input offsets.
	Decoded   Source = "decoded model text"
	SavedText Source = "saved model text"
)

// Session is the caller's harness session ID. Empty disables deduplication.
type Session string

// StringBoundary describes the context outside decoded detector input.
// It affects key notices only, never which bytes the detector can match.
type StringBoundary struct {
	Quoted, Padding bool
}

// ModelText keeps presentation context alongside a decoded string.
type ModelText struct {
	Text string
	StringBoundary
}

// Result contains only notices and a block on refusal. Text can contain
// plaintext after successful Restore and is for execution only.
type Result struct {
	Block   *exitcheck.Block
	Text    string `json:"-"`
	Notices []string
	Edits   []Edit `json:"-"`
}

// Edit substitutes a safe handle for a half-open range of decoded bytes.
type Edit struct {
	Handle     string
	Start, End int
}

// Engine borrows the caller's opened vault, including its injected clock
// (vault.Options.Now). It does not cache plaintext between calls.
type Engine struct {
	v      *vault.Vault
	policy exitcheck.Policy
}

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
	return &Engine{v: v, policy: exitcheck.Policy{AllowedPaths: slices.Clone(cfg.Policy.AllowedPaths)}}, nil
}

func validPath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && !strings.ContainsRune(path, 0)
}
