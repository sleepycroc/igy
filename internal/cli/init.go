package cli

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"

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
				v, createErr := (vault.Options{}).Create(cmd.Context(), path, setup.keys)
				if createErr != nil {
					return fmt.Errorf("create vault: %w", createErr)
				}
				closeErr := v.Close()
				_, printErr := fmt.Fprintln(cmd.OutOrStdout(), "Recovery key:", keystore.FormatRecovery(recovery))
				return errors.Join(closeErr, printErr, setup.persist(cmd, path))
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

func (s masterSetup) persist(cmd *cobra.Command, path string) error {
	if !s.store {
		return nil
	}
	h, err := vault.ReadHeader(cmd.Context(), path)
	if err != nil {
		return err
	}
	if err = keyring(h.ID).Store(s.keys.Master); err == nil {
		return nil
	}
	if _, writeErr := fmt.Fprintln(cmd.ErrOrStderr(), "OS storage unavailable; set a passphrase."); writeErr != nil {
		return errors.Join(err, writeErr)
	}
	fallback, setupErr := newMaster(cmd, s.keys.Recovery, true)
	if setupErr == nil {
		setupErr = (vault.Options{}).Recover(cmd.Context(), path, fallback.keys)
	}
	if setupErr != nil {
		return fmt.Errorf("save the recovery key and retry with igy recover: %w", errors.Join(err, setupErr))
	}
	return nil
}
