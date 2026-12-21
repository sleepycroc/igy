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
)

// exitScrub is the `igy run claude` post-exit callback (D42). It scrubs, in
// live mode, every transcript written since the wrapper started: a session
// resumed elsewhere may still be appending, so lines are never reflowed.
type exitScrub struct {
	engine *engine.Engine
	out    io.Writer
	since  time.Time
	home   string
}

// scrubsAfterExit selects programs whose session store igy scrubs at exit.
func scrubsAfterExit(program string) bool {
	return filepath.Base(program) == "claude"
}

func newExitScrub(e *engine.Engine, out io.Writer, now time.Time) (*exitScrub, error) {
	home, err := scrubHome("claude")
	if err != nil {
		return nil, err
	}
	// Some filesystems store whole-second modification times.
	return &exitScrub{engine: e, out: out, since: now.Truncate(time.Second), home: home}, nil
}

func (s *exitScrub) AfterExit(ctx context.Context, _ int) error {
	var written []string
	err := filepath.WalkDir(filepath.Join(s.home, "projects"), func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() || !strings.HasSuffix(path, ".jsonl") {
			return err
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
		r, scrubErr := o.Scrub(ctx, "claude", path)
		err = errors.Join(err, scrubErr, writeScrubReport(s.out, r))
	}
	return err
}
