package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/sleepycroc/igy/internal/config"
	"github.com/sleepycroc/igy/internal/keystore"
	"github.com/sleepycroc/igy/internal/vault"
)

func keyring(id string) keystore.OSKeyring {
	return keystore.OSKeyring{Service: "igy:" + id}
}

func secret(cmd *cobra.Command, prompt string) ([]byte, error) {
	in := cmd.InOrStdin()
	if f, ok := in.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		return hidden(cmd, f, prompt)
	}
	value, err := io.ReadAll(in)
	if err != nil {
		return nil, fmt.Errorf("read input: %w", err)
	}
	if before, ok := bytes.CutSuffix(value, []byte("\n")); ok {
		value = bytes.TrimSuffix(before, []byte("\r"))
	}
	return value, nil
}

func hidden(cmd *cobra.Command, f *os.File, prompt string) ([]byte, error) {
	if _, err := fmt.Fprint(cmd.ErrOrStderr(), prompt, ": "); err != nil {
		return nil, err
	}
	value, err := term.ReadPassword(int(f.Fd()))
	_, newlineErr := fmt.Fprintln(cmd.ErrOrStderr())
	return value, errors.Join(err, newlineErr)
}

func passphrase(cmd *cobra.Command) func(context.Context) ([]byte, error) {
	return func(ctx context.Context) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		// Piped input belongs to the command, never to its unlock prompt.
		if f, ok := cmd.InOrStdin().(*os.File); !ok || term.IsTerminal(int(f.Fd())) {
			return secret(cmd, "Passphrase")
		}
		device := "/dev/tty"
		if runtime.GOOS == "windows" {
			device = "CONIN$"
		}
		tty, err := os.Open(device)
		if err != nil {
			return nil, fmt.Errorf("open terminal for passphrase: %w", err)
		}
		value, err := hidden(cmd, tty, "Passphrase")
		return value, errors.Join(err, tty.Close())
	}
}

type vaultAction func(*cobra.Command, *vault.Vault, []string) error

func unlocked(action vaultAction) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, args []string) (err error) {
		ctx := cmd.Context()
		cfg, err := config.Load(ctx)
		if err != nil {
			return err
		}
		path := cfg.Paths.VaultDB
		h, err := vault.ReadHeader(ctx, path)
		if err != nil {
			return fmt.Errorf("read vault (run igy init for a new vault): %w", err)
		}
		r := keystore.Resolver{LookupEnv: os.LookupEnv, ReadPassphrase: passphrase(cmd)}
		if h.Params == nil {
			r.Keyring = keyring(h.ID)
		}
		master, err := r.Resolve(ctx, h.Params)
		if err != nil {
			return fmt.Errorf("unlock vault: %w", err)
		}
		v, err := (vault.Options{}).Open(ctx, path, master)
		if err != nil {
			return fmt.Errorf("open vault: %w", err)
		}
		defer func() { err = errors.Join(err, v.Close()) }()
		return action(cmd, v, args)
	}
}
