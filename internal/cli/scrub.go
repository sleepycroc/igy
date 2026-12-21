package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/sleepycroc/igy/internal/config"
	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/scrub"
	"github.com/sleepycroc/igy/internal/vault"
)

var (
	errUnscrubbed = errors.New("session storage remains unscrubbed")
	errSelector   = errors.New("--session requires a non-empty session ID")
	errSetup      = errors.New("could not open scrub configuration or vault")
	errUsage      = errors.New("expected scrub <claude|codex> [--session id | --all | --hook] [--offline] [--backup]")
)

func newScrubCommand() *cobra.Command {
	var id string
	var all, offline, backup, hook bool
	cmd := &cobra.Command{
		Use:       "scrub <harness>",
		Short:     "Mask residual values in Claude Code or Codex session storage",
		ValidArgs: []string{"claude", "codex"},
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) != 1 || (args[0] != "claude" && args[0] != "codex") {
				return errUsage
			}
			if cmd.Flags().Changed("session") && id == "" {
				return errSelector
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) (err error) {
			report := cmd.OutOrStdout()
			if hook {
				if id, report, err = hookSelector(cmd); err != nil {
					return err
				}
			}
			home, err := scrubHome(args[0])
			if err != nil {
				return errSetup
			}
			return withScrubEngine(cmd, func(eng *engine.Engine) error {
				o := scrub.Options{Home: home, Offline: offline, Backup: backup, Engine: eng}
				r, scrubErr := o.Scrub(cmd.Context(), args[0], id)
				if hook && errors.Is(scrubErr, scrub.ErrTarget) {
					// The first prompt of a session fires before its transcript exists.
					return nil
				}
				scrubErr = errors.Join(scrubErr, writeScrubReport(report, r))
				if offline && len(r.Deferred)+len(r.Unscrubbed) > 0 {
					return errors.Join(scrubErr, errUnscrubbed)
				}
				return scrubErr
			})
		},
	}
	cmd.SetFlagErrorFunc(func(*cobra.Command, error) error { return errUsage })
	cmd.Flags().StringVar(&id, "session", "", "Scrub this session ID")
	cmd.Flags().BoolVar(&all, "all", false, "Scrub all sessions (default)")
	cmd.Flags().BoolVar(&hook, "hook", false, "Scrub the session named by the hook payload on stdin")
	cmd.MarkFlagsMutuallyExclusive("session", "all", "hook")
	cmd.Flags().BoolVar(&offline, "offline", false, "Allow length-changing rewrites (sessions must be closed)")
	cmd.Flags().BoolVar(&backup, "backup", false, "Keep private backups containing the original values")
	return cmd
}

// withScrubEngine hides setup diagnostics, which can name local paths.
func withScrubEngine(cmd *cobra.Command, run func(*engine.Engine) error) (err error) {
	cfg, err := config.Load(cmd.Context())
	if err != nil {
		return errSetup
	}
	h, err := vault.ReadHeader(cmd.Context(), cfg.Paths.VaultDB)
	if err != nil {
		return errSetup
	}
	v, err := openVault(cmd, cfg.Paths.VaultDB, h)
	if err != nil {
		return errSetup
	}
	defer func() {
		if v.Close() != nil {
			err = errors.Join(err, errSetup)
		}
	}()
	eng, err := engine.New(cfg, v)
	if err != nil {
		return errSetup
	}
	return run(eng)
}

// hookSelector reads the session_id that Claude Code and Codex hooks send.
// Hook stdout can become model context, so the report goes to stderr.
func hookSelector(cmd *cobra.Command) (string, io.Writer, error) {
	var p struct {
		Session string `json:"session_id"`
	}
	if json.NewDecoder(io.LimitReader(cmd.InOrStdin(), 32<<20)).Decode(&p) != nil || p.Session == "" {
		return "", nil, errSelector
	}
	return p.Session, cmd.ErrOrStderr(), nil
}

func scrubHome(h string) (string, error) {
	key := "CLAUDE_CONFIG_DIR"
	if h == "codex" {
		key = "CODEX_HOME"
	}
	if p := os.Getenv(key); p != "" {
		return filepath.Abs(p)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "."+h), nil
}

func writeScrubReport(w io.Writer, r scrub.Report) error {
	for _, group := range []struct {
		name  string
		items []string
	}{{"changed", r.Changed}, {"deferred", r.Deferred}, {"unscrubbed", r.Unscrubbed}} {
		for _, item := range group.items {
			if _, e := fmt.Fprintln(w, group.name, item); e != nil {
				return errors.New("could not write scrub report")
			}
		}
	}
	return nil
}
