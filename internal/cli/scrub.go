package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/sleepycroc/igy/internal/config"
	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/keystore"
	"github.com/sleepycroc/igy/internal/scrub"
	"github.com/sleepycroc/igy/internal/vault"
)

var (
	errUnscrubbed = errors.New("session storage remains unscrubbed")
	errSelector   = errors.New("--session requires a non-empty session ID")
	errSetup      = errors.New("could not open scrub configuration or vault")
	errUsage      = errors.New("expected scrub <claude|codex> [--session id | --all] [--offline] [--backup]")
)

func newScrubCommand() *cobra.Command {
	var id string
	var all, offline, backup bool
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
			home, err := scrubHome(args[0])
			if err != nil {
				return errSetup
			}
			cfg, err := config.Load(cmd.Context())
			if err != nil {
				return errSetup
			}
			v, err := scrubVault(cmd.Context(), cfg.Paths.VaultDB)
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
			o := scrub.Options{Home: home, Offline: offline, Backup: backup, Engine: eng}
			r, err := o.Scrub(cmd.Context(), args[0], id)
			err = errors.Join(err, writeScrubReport(cmd.OutOrStdout(), r))
			if offline && len(r.Deferred)+len(r.Unscrubbed) > 0 {
				return errors.Join(err, errUnscrubbed)
			}
			return err
		},
	}
	cmd.SetFlagErrorFunc(func(*cobra.Command, error) error { return errUsage })
	cmd.Flags().StringVar(&id, "session", "", "Scrub this session ID")
	cmd.Flags().BoolVar(&all, "all", false, "Scrub all sessions (default)")
	cmd.MarkFlagsMutuallyExclusive("session", "all")
	cmd.Flags().BoolVar(&offline, "offline", false, "Allow length-changing rewrites (sessions must be closed)")
	cmd.Flags().BoolVar(&backup, "backup", false, "Keep private backups containing the original values")
	return cmd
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

func scrubVault(ctx context.Context, path string) (*vault.Vault, error) {
	h, err := vault.ReadHeader(ctx, path)
	if err != nil {
		return nil, err
	}
	r := keystore.Resolver{LookupEnv: os.LookupEnv}
	if h.Params == nil {
		r.Keyring = keystore.OSKeyring{Service: "igy:" + h.ID}
	}
	key, err := r.Resolve(ctx, h.Params)
	if err != nil {
		return nil, err
	}
	return (vault.Options{}).Open(ctx, path, key)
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
