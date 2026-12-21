package cli

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"github.com/zalando/go-keyring"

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
				return setup.replace(cmd, path)
			})
		},
	}
}

// Keep the current OS credential intact until Recover commits the new
// envelope. A crash after commit leaves the staged credential usable.
func (s masterSetup) replace(cmd *cobra.Command, path string) error {
	ctx := cmd.Context()
	if !s.store {
		return (vault.Options{}).Recover(ctx, path, s.keys)
	}
	h, err := vault.ReadHeader(ctx, path)
	if err != nil {
		return err
	}
	staged := stagedKeyring(h.ID)
	// Never overwrite a key left between commit and promotion.
	_, loadErr := staged.Load()
	if !errors.Is(loadErr, keyring.ErrNotFound) || staged.Store(s.keys.Master) != nil {
		fallback, fallbackErr := s.fallback(cmd)
		if fallbackErr != nil {
			return fallbackErr
		}
		return (vault.Options{}).Recover(ctx, path, fallback.keys)
	}
	if err = (vault.Options{}).Recover(ctx, path, s.keys); err != nil {
		var wrong *keystore.WrongKeyError
		if errors.As(err, &wrong) {
			return errors.Join(err, staged.Delete())
		}
		// A commit/close error can have an uncertain outcome.
		return err
	}
	if err = keyringForVault(h.ID).Store(s.keys.Master); err != nil {
		return fmt.Errorf("vault recovered; master remains in staging: %w", err)
	}
	return staged.Delete()
}

// Never unlink the lock file: all processes must lock the same inode.
// Ownership ends when the descriptor closes, including on process death.
func changingMaster(cmd *cobra.Command, action func(string) error) (err error) {
	cfg, err := config.Load(cmd.Context())
	if err != nil {
		return err
	}
	path := cfg.Paths.VaultDB
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open setup lock: %w", err)
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	if err = lockSetup(lock); err != nil {
		return fmt.Errorf("lock vault for setup: %w", err)
	}
	return action(path)
}
