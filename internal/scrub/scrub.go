// Package scrub masks residual values in harness session storage. Live calls
// assume append-only harness writers; Offline requires quiescent sessions.
package scrub

import (
	"bufio"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/sleepycroc/igy/internal/engine"
)

// Options configures one invocation. Home is the harness configuration root.
type (
	Options struct {
		Engine          *engine.Engine
		reserve         func(string) error
		Home            string
		Offline, Backup bool
	}
	// Report identifies modified stores, lines deferred until exit and failures.
	Report struct{ Changed, Deferred, Unscrubbed []string }
)

var (
	errFile = errors.New("not a regular harness session file")
	// ErrTarget indicates an unknown harness, missing session, or invalid selector.
	ErrTarget = errors.New("unknown harness or session")
)

type (
	job struct {
		engine          *engine.Engine
		mask            func(context.Context, string) (string, error)
		offline, backup bool
	}
	target struct{ path, id, label string }
)

// Scrub accepts an absolute transcript path, a session ID, or an empty selector
// for all sessions. Store failures are returned in the report, not discarded.
func (o Options) Scrub(ctx context.Context, harness, selector string) (Report, error) {
	var r Report
	if o.Engine == nil {
		return r, engine.ErrVault
	}
	if !filepath.IsAbs(o.Home) {
		return r, ErrTarget
	}
	sessions, err := o.discover(harness, selector)
	if err != nil {
		return r, safeFailure(err)
	}
	index := make(map[string][]int64)
	for _, s := range sessions {
		j := o.replay()
		if err = j.jsonl(ctx, s, &r); err != nil {
			r.failure(s.label, err)
			continue
		}
		if o.Offline && harness == "codex" {
			positions, e := lineStarts(s.path)
			if e != nil {
				r.failure(s.label, e)
			} else {
				index[s.id] = positions
			}
		}
	}
	if harness == "codex" {
		id := selector
		if filepath.IsAbs(id) {
			id = sessions[0].id
		}
		if err = o.history(ctx, id, index, &r); err != nil {
			return r, safeFailure(err)
		}
	}
	return r, ctx.Err()
}

// A disk replay must not claim a notice intended for a subsequent interactive turn.
func (o Options) replay() job {
	j := job{engine: o.Engine, offline: o.Offline, backup: o.Backup}
	j.mask = func(ctx context.Context, s string) (string, error) {
		if o.reserve != nil {
			return s, o.reserve(s)
		}
		v, err := o.Engine.MaskOutside(ctx, "", engine.ModelBound, s, nil)
		return v.Text, err
	}
	return j
}

func (o Options) discover(h, selector string) ([]target, error) {
	var sub string
	switch h {
	case "claude":
		sub = "projects"
	case "codex":
		sub = "sessions"
	default:
		return nil, ErrTarget
	}
	root := filepath.Join(o.Home, sub)
	// Hooks can return the physical path (e.g. /private/var on macOS) while
	// the configured home uses a symlinked parent. Compare the same namespace.
	if filepath.IsAbs(selector) {
		var rootErr, pathErr error
		root, rootErr = filepath.EvalSymlinks(root)
		selector, pathErr = filepath.EvalSymlinks(selector)
		if err := errors.Join(rootErr, pathErr); err != nil {
			return nil, err
		}
	}
	var found []target
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.Type().IsRegular() {
			return nil
		}
		id, ok := sessionID(h, d.Name())
		if ok && (selector == "" || selector == id || selector == path) {
			found = append(found, target{path: path, id: id, label: storeLabel(h+" transcript", id)})
		}
		return nil
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if selector != "" && len(found) != 1 {
		return nil, ErrTarget
	}
	return found, nil
}

func sessionID(h, name string) (string, bool) {
	base, ok := strings.CutSuffix(name, ".jsonl")
	if !ok {
		return "", false
	}
	if h == "claude" {
		return base, true
	}
	if !strings.HasPrefix(base, "rollout-") || len(base) < 45 {
		return "", false
	}
	return base[len(base)-36:], true
}

// Ordinals in Codex history are zero-based. The final offset is EOF, also
// the resume cursor after the last complete record.
func lineStarts(path string) ([]int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	rd := bufio.NewReader(f)
	out := []int64{0}
	var at int64
	for {
		line, e := rd.ReadBytes('\n')
		at += int64(len(line))
		if len(line) > 0 {
			out = append(out, at)
		}
		if e != nil {
			if !errors.Is(e, io.EOF) {
				err = e
			}
			break
		}
	}
	return out, errors.Join(err, f.Close())
}
