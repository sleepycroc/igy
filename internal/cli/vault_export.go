package cli

import (
	"github.com/spf13/cobra"

	"github.com/sleepycroc/igy/internal/vault"
)

func newVaultExportCommand() *cobra.Command {
	return &cobra.Command{
		Use: "export <path>", Short: "Export an encrypted snapshot to a new file",
		Args: cobra.ExactArgs(1),
		RunE: unlocked(func(cmd *cobra.Command, v *vault.Vault, args []string) error {
			return v.Export(cmd.Context(), args[0])
		}),
	}
}
