package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

func newAddCommand() *cobra.Command {
	var kind, label string
	cmd := &cobra.Command{
		Use: "add", Short: "Save a value from a hidden prompt or stdin and print its token",
		Args: cobra.ExactArgs(0),
		RunE: unlocked(func(cmd *cobra.Command, v *vault.Vault, _ []string) error {
			var entry vault.Entry
			if cmd.Flags().Changed("type") {
				t, err := token.ParseType(strings.ToUpper(kind))
				if err != nil {
					return err
				}
				entry.Type = t
			}
			value, err := secret(cmd, "Value")
			if err != nil {
				return err
			}
			entry.Value, entry.Label = string(value), label
			clear(value)
			entry, err = classify(entry)
			if err != nil {
				return err
			}
			staged := v.Staged()
			handle, err := register(cmd.Context(), staged, entry)
			if err != nil {
				return fmt.Errorf("add value: %w", err)
			}
			if err = staged.Commit(cmd.Context()); err != nil {
				return fmt.Errorf("add value: %w", err)
			}
			if cmd.Flags().Changed("label") {
				if err = v.SetLabel(cmd.Context(), handle, label); err != nil {
					return fmt.Errorf("set label: %w", err)
				}
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), handle)
			return err
		}),
	}
	cmd.Flags().StringVar(&kind, "type", "", "KEY, PW, PHONE, EMAIL, RRN, CARD or NAME (default: detect)")
	cmd.Flags().StringVar(&label, "label", "", "Public label (never put a secret here)")
	return cmd
}

var errAlternate = errors.New("alternate spellings are not supported yet; only the stored spelling is masked")

// GetOrCreate can reserve an alias even on a hit. Explicit registrations
// must discard the whole stage if the token restores different bytes.
func register(ctx context.Context, staged *vault.Vault, entry vault.Entry) (string, error) {
	handle, err := staged.GetOrCreate(ctx, entry)
	if err != nil {
		return "", err
	}
	stored, err := staged.Resolve(ctx, handle)
	if err != nil {
		return "", err
	}
	if stored.Status != vault.Live {
		return "", vault.ErrConflict
	}
	if stored.Value != entry.Value {
		return handle, fmt.Errorf("[igy] %s: %w", handle, errAlternate)
	}
	return handle, nil
}

var errAmbiguous = errors.New("cannot infer a single value type; specify --type")

func classify(entry vault.Entry) (vault.Entry, error) {
	if entry.Value == "" {
		return vault.Entry{}, vault.ErrEmpty
	}
	if entry.Type != "" && entry.Type != token.KEY {
		return entry, nil
	}
	findings := detect.Detect(entry.Value, detect.Options{Label: entry.Label})
	if len(findings) == 1 {
		f := findings[0]
		match := entry.Value[f.Start:f.End]
		// Never infer a type from just a substring of an opaque password.
		if match == entry.Value || f.Type == detect.Key && match == strings.Trim(entry.Value, " \t\r\n'\"") {
			if entry.Type == "" {
				entry.Type = token.Type(f.Type)
			}
			entry.Provider, entry.Evidence = f.Provider, string(f.ProviderEvidence)
		}
	}
	if entry.Type == "" {
		return vault.Entry{}, errAmbiguous
	}
	return entry, nil
}
