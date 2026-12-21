package cli

import (
	"errors"

	"github.com/spf13/cobra"

	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

func newIgnoreCommand() *cobra.Command {
	return &cobra.Command{
		Use: "ignore [token]", Short: "Ignore a false positive by token or by value on stdin",
		Args: cobra.MaximumNArgs(1),
		RunE: unlocked(func(cmd *cobra.Command, v *vault.Vault, args []string) error {
			if len(args) == 1 {
				return ignoreToken(cmd, v, args[0])
			}
			raw, err := secret(cmd, "Value")
			if err != nil {
				return err
			}
			value := string(raw)
			clear(raw)
			entry, err := classify(vault.Entry{Value: value})
			if errors.Is(err, errAmbiguous) {
				// PW lookup is byte-exact, including for opaque registered names.
				entry = vault.Entry{Type: token.PW, Value: value}
			} else if err != nil {
				return err
			}
			handle, err := v.Lookup(cmd.Context(), entry.Type, value)
			if errors.Is(err, vault.ErrUnknown) {
				return v.Ignore(cmd.Context(), entry.Type, value)
			}
			if err != nil {
				return err
			}
			return ignoreToken(cmd, v, handle)
		}),
	}
}

func ignoreToken(cmd *cobra.Command, v *vault.Vault, handle string) error {
	t, err := token.Parse(handle)
	if err != nil {
		return err
	}
	result, err := v.Resolve(cmd.Context(), handle)
	if err != nil {
		return err
	}
	switch result.Status {
	case vault.Live:
		return v.Ignore(cmd.Context(), t.Type(), result.Value)
	case vault.Deleted:
		return vault.ErrDenied
	case vault.Unknown:
		return vault.ErrUnknown
	}
	return vault.ErrSchema
}
