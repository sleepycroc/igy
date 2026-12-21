package cli

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/sleepycroc/igy/internal/config"
	"github.com/sleepycroc/igy/internal/keystore"
	"github.com/sleepycroc/igy/internal/vault"
)

func newRecoverCommand() *cobra.Command {
	return &cobra.Command{
		Use: "recover", Short: "Replace the master key using the recovery key",
		Args: cobra.ExactArgs(0),
		RunE: func(cmd *cobra.Command, _ []string) error {
			raw, err := secret(cmd, "Recovery key")
			if err != nil {
				return err
			}
			recovery, err := keystore.ParseRecovery(string(raw))
			clear(raw)
			if err != nil {
				return err
			}
			setup, err := newMaster(cmd, recovery, false)
			if err != nil {
				return err
			}
			return changingMaster(cmd, func(path string) error {
				if recoverErr := (vault.Options{}).Recover(cmd.Context(), path, setup.keys); recoverErr != nil {
					return fmt.Errorf("recover vault: %w", recoverErr)
				}
				return setup.persist(cmd, path)
			})
		},
	}
}

// SQLite serializes the envelope writes, but its transaction ends before the
// OS credential write. Keep both in the same exclusive setup operation.
func changingMaster(cmd *cobra.Command, action func(string) error) (err error) {
	cfg, err := config.Load(cmd.Context())
	if err != nil {
		return err
	}
	path := cfg.Paths.VaultDB
	lock := path + ".setup"
	if err = os.Mkdir(lock, 0o700); err != nil {
		return fmt.Errorf("lock vault for setup: %w", err)
	}
	defer func() { err = errors.Join(err, os.Remove(lock)) }()
	return action(path)
}
