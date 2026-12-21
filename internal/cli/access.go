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

func keyringForVault(id string) keystore.OSKeyring {
	return keystore.OSKeyring{Service: "igy:" + id}
}

func stagedKeyring(id string) keystore.OSKeyring {
	return keyringForVault(id + ":pending")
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
	return func(cmd *cobra.Command, args []string) error {
		return withVault(cmd, func(_ config.Config, v *vault.Vault) error {
			return action(cmd, v, args)
		})
	}
}

func withVault(cmd *cobra.Command, action func(config.Config, *vault.Vault) error) (err error) {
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
	v, err := openVault(cmd, path, h)
	if err != nil {
		return fmt.Errorf("open vault: %w", err)
	}
	defer func() { err = errors.Join(err, v.Close()) }()
	return action(cfg, v)
}

func openVault(cmd *cobra.Command, path string, h vault.Header) (*vault.Vault, error) {
	ctx := cmd.Context()
	open := func(r keystore.Resolver) (*vault.Vault, error) {
		master, err := r.Resolve(ctx, h.Params)
		if err != nil {
			return nil, fmt.Errorf("unlock vault: %w", err)
		}
		return (vault.Options{}).Open(ctx, path, master)
	}
	if _, override := os.LookupEnv("IGY_MASTER_KEY"); override || h.Params != nil {
		// A command hook has no interactive unlock channel and a prompt
		// could leave the harness waiting until its fail-open timeout.
		resolver := keystore.Resolver{LookupEnv: os.LookupEnv}
		if cmd.Name() != "hook" {
			resolver.ReadPassphrase = passphrase(cmd)
		}
		return open(resolver)
	}
	v, err := open(keystore.Resolver{Keyring: keyringForVault(h.ID)})
	var wrong *keystore.WrongKeyError
	var unavailable *keystore.UnavailableError
	if errors.As(err, &wrong) || errors.As(err, &unavailable) {
		staged, stageErr := open(keystore.Resolver{Keyring: stagedKeyring(h.ID)})
		if stageErr == nil {
			return staged, nil
		}
		return nil, errors.Join(err, stageErr)
	}
	return v, err
}
