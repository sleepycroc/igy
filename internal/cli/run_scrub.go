package cli

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"time"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/scrub"
	"github.com/sleepycroc/igy/internal/wrap"
)

// exitScrub is the `igy run` post-exit callback (D42). It scrubs, in
// live mode, every transcript written since the wrapper started: a session
// resumed elsewhere may still be appending, so lines are never reflowed.
type exitScrub struct {
	engine  *engine.Engine
	out     io.Writer
	since   time.Time
	home    string
	harness string
}

func bindExitScrub(r *wrap.Runner, program string, now time.Time) error {
	name := filepath.Base(program)
	if name != "claude" && name != "codex" {
		return nil
	}
	home, err := scrubHome(name)
	if err != nil {
		return err
	}
	// Some filesystems store whole-second modification times.
	r.Hook = &exitScrub{
		engine: r.Engine, out: r.Notices, since: now.Truncate(time.Second),
		home: home, harness: name,
	}
	return nil
}

func (s *exitScrub) AfterExit(ctx context.Context, _ int) error {
	o := scrub.Options{Home: s.home, Engine: s.engine, Since: s.since}
	r, err := o.Scrub(ctx, s.harness, "")
	return errors.Join(err, writeScrubReport(s.out, r))
}
