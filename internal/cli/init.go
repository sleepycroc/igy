package cli

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/sleepycroc/igy/internal/keystore"
	"github.com/sleepycroc/igy/internal/vault"
)

func newInitCommand() *cobra.Command {
	var derive bool
	cmd := &cobra.Command{
		Use: "init", Short: "Create a vault and display its recovery key once",
		Args: cobra.ExactArgs(0),
		RunE: func(cmd *cobra.Command, _ []string) error {
			recovery, err := keystore.NewWrappingKey(rand.Reader)
			if err != nil {
				return err
			}
			setup, err := newMaster(cmd, recovery, derive)
			if err != nil {
				return err
			}
			return changingMaster(cmd, func(path string) error {
				if createErr := setup.create(cmd, path); createErr != nil {
					return fmt.Errorf("create vault: %w", createErr)
				}
				_, printErr := fmt.Fprintln(cmd.OutOrStdout(), "Recovery key:", keystore.FormatRecovery(recovery))
				return printErr
			})
		},
	}
	cmd.Flags().BoolVar(&derive, "passphrase", false, "Use a hidden passphrase instead of OS storage")
	return cmd
}

type masterSetup struct {
	keys  vault.Keys
	store bool
}

func newMaster(cmd *cobra.Command, recovery keystore.WrappingKey, derive bool) (masterSetup, error) {
	keys := vault.Keys{Recovery: recovery}
	r := keystore.Resolver{LookupEnv: os.LookupEnv}
	if derive {
		params, err := keystore.NewParams(rand.Reader)
		if err != nil {
			return masterSetup{}, err
		}
		keys.Params = &params
		r = keystore.Resolver{ReadPassphrase: passphrase(cmd)}
	}
	master, err := r.Resolve(cmd.Context(), keys.Params)
	var unavailable *keystore.UnavailableError
	store := !derive && errors.As(err, &unavailable)
	if store {
		master, err = keystore.NewWrappingKey(rand.Reader)
	}
	if err != nil {
		return masterSetup{}, fmt.Errorf("prepare master: %w", err)
	}
	keys.Master = master
	return masterSetup{keys: keys, store: store}, nil
}

func (s masterSetup) create(cmd *cobra.Command, path string) error {
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		if err == nil {
			return os.ErrExist
		}
		return err
	}
	keys := s.keys
	if s.store {
		stored, err := s.createWithKeyring(cmd, path)
		if err != nil || stored {
			return err
		}
		fallback, err := s.fallback(cmd)
		if err != nil {
			return err
		}
		keys = fallback.keys
	}
	v, err := (vault.Options{}).Create(cmd.Context(), path, keys)
	if err != nil {
		return err
	}
	return v.Close()
}

// Create generates the service ID. Keep this first database private until
// the credential exists, and discard it before asking for a fallback.
func (s masterSetup) createWithKeyring(cmd *cobra.Command, path string) (stored bool, err error) {
	dir, err := os.MkdirTemp(filepath.Dir(path), ".igy-init-*")
	if err != nil {
		return false, err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()
	tmp := filepath.Join(dir, "vault.db")
	v, err := (vault.Options{}).Create(cmd.Context(), tmp, s.keys)
	if err != nil {
		return false, err
	}
	if err = v.Close(); err != nil {
		return false, err
	}
	h, err := vault.ReadHeader(cmd.Context(), tmp)
	if err != nil {
		return false, err
	}
	ring := keyringForVault(h.ID)
	if storeErr := ring.Store(s.keys.Master); storeErr != nil {
		return false, nil
	}
	if err = os.Link(tmp, path); err != nil {
		return false, errors.Join(err, ring.Delete())
	}
	return true, nil
}

func (s masterSetup) fallback(cmd *cobra.Command) (masterSetup, error) {
	if _, writeErr := fmt.Fprintln(cmd.ErrOrStderr(), "OS storage unavailable; set a passphrase."); writeErr != nil {
		return masterSetup{}, writeErr
	}
	return newMaster(cmd, s.keys.Recovery, true)
}
