package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/sleepycroc/igy/internal/config"
	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/keystore"
	"github.com/sleepycroc/igy/internal/scrub"
	"github.com/sleepycroc/igy/internal/vault"
)

var errUnscrubbed = errors.New("session storage remains unscrubbed")

func newScrubCommand() *cobra.Command {
	var id string
	var all, offline, backup bool
	cmd := &cobra.Command{
		Use:       "scrub <harness>",
		Short:     "Mask residual values in Claude Code or Codex session storage",
		ValidArgs: []string{"claude", "codex"},
		Args:      cobra.MatchAll(cobra.ExactArgs(1), cobra.OnlyValidArgs),
		RunE: func(cmd *cobra.Command, args []string) (err error) {
			home, err := scrubHome(args[0])
			if err != nil {
				return err
			}
			cfg, err := config.Load(cmd.Context())
			if err != nil {
				return err
			}
			v, err := scrubVault(cmd.Context(), cfg.Paths.VaultDB)
			if err != nil {
				return err
			}
			defer func() { err = errors.Join(err, v.Close()) }()
			eng, err := engine.New(cfg, v)
			if err != nil {
				return err
			}
			o := scrub.Options{Home: home, Offline: offline, Backup: backup, Engine: eng}
			r, err := o.Scrub(cmd.Context(), args[0], id)
			for _, group := range []struct {
				name  string
				items []string
			}{{"changed", r.Changed}, {"deferred", r.Deferred}, {"unscrubbed", r.Unscrubbed}} {
				for _, item := range group.items {
					if _, e := fmt.Fprintln(cmd.OutOrStdout(), group.name, item); e != nil {
						return errors.Join(err, e)
					}
				}
			}
			if offline && len(r.Deferred)+len(r.Unscrubbed) > 0 {
				return errors.Join(err, errUnscrubbed)
			}
			return err
		},
	}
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
