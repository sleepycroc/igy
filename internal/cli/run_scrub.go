package cli

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"path/filepath"
	"strings"
	"time"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/scrub"
	"github.com/sleepycroc/igy/internal/wrap"
)

// exitScrub is the `igy run` post-exit callback (D42). It scrubs, in
// live mode, every transcript written since the wrapper started: a session
// resumed elsewhere may still be appending, so lines are never reflowed.
type exitScrub struct {
	engine             *engine.Engine
	out                io.Writer
	since              time.Time
	home               string
	harness, directory string
}

func bindExitScrub(r *wrap.Runner, program string, now time.Time) error {
	name := filepath.Base(program)
	var directory string
	switch name {
	case "claude":
		directory = "projects"
	case "codex":
		directory = "sessions"
	default:
		return nil
	}
	home, err := scrubHome(name)
	if err != nil {
		return err
	}
	// Some filesystems store whole-second modification times.
	r.Hook = &exitScrub{
		engine: r.Engine, out: r.Notices, since: now.Truncate(time.Second),
		home: home, harness: name, directory: directory,
	}
	return nil
}

func (s *exitScrub) AfterExit(ctx context.Context, _ int) error {
	var written []string
	err := filepath.WalkDir(filepath.Join(s.home, s.directory), func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() || !strings.HasSuffix(path, ".jsonl") {
			return err
		}
		if s.harness == "codex" && !strings.HasPrefix(d.Name(), "rollout-") {
			return nil
		}
		info, err := d.Info()
		if err == nil && !info.ModTime().Before(s.since) {
			written = append(written, path)
		}
		return err
	})
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	o := scrub.Options{Home: s.home, Engine: s.engine}
	for _, path := range written {
		r, scrubErr := o.Scrub(ctx, s.harness, path)
		err = errors.Join(err, scrubErr, writeScrubReport(s.out, r))
	}
	return err
}
