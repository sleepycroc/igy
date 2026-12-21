package cli

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/sleepycroc/igy/internal/config"
	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/keystore"
	"github.com/sleepycroc/igy/internal/vault"
	"github.com/sleepycroc/igy/internal/wrap"
)

func newRunCommand() *cobra.Command {
	return &cobra.Command{
		Use: "run <harness> [args...]", Short: "Mask pasted input before it reaches a harness",
		DisableFlagParsing: true, Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			code, err := runHarness(cmd, args)
			if err == nil && code != 0 {
				// main maps all Cobra errors to 1. The terminal, callback and
				// vault have all finished cleanup before this CLI-only exit.
				os.Exit(code)
			}
			return err
		},
	}
}

func runHarness(cmd *cobra.Command, args []string) (code int, err error) {
	r := wrap.Runner{Input: cmd.InOrStdin(), Output: cmd.OutOrStdout(), Notices: cmd.ErrOrStderr()}
	if !wrap.Supported {
		return r.Run(cmd.Context(), args[0], args[1:])
	}
	cfg, err := config.Load(cmd.Context())
	if err != nil {
		return 0, err
	}
	v, err := openRunVault(cmd.Context(), cfg.Paths.VaultDB)
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, v.Close()) }()
	r.Engine, err = engine.New(cfg, v)
	if err != nil {
		return 0, err
	}
	r.Session = engine.Session(rand.Text())
	if scrubsAfterExit(args[0]) {
		hook, hookErr := newExitScrub(r.Engine, cmd.ErrOrStderr(), time.Now())
		if hookErr != nil {
			return 0, hookErr
		}
		r.Hook = hook
	}
	return r.Run(cmd.Context(), args[0], args[1:])
}

func openRunVault(ctx context.Context, path string) (*vault.Vault, error) {
	h, err := vault.ReadHeader(ctx, path)
	if err != nil {
		return nil, fmt.Errorf("read vault (run igy init for a new vault): %w", err)
	}
	resolver := keystore.Resolver{LookupEnv: os.LookupEnv}
	if h.Params == nil {
		resolver.Keyring = keystore.OSKeyring{Service: "igy:" + h.ID}
	}
	key, err := resolver.Resolve(ctx, h.Params)
	if err != nil {
		return nil, fmt.Errorf("unlock vault: %w", err)
	}
	return (vault.Options{}).Open(ctx, path, key)
}
