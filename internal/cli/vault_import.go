package cli

import (
	"github.com/spf13/cobra"

	"github.com/sleepycroc/igy/internal/config"
	"github.com/sleepycroc/igy/internal/vault"
)

func newVaultImportCommand() *cobra.Command {
	return &cobra.Command{
		Use: "import <path>", Short: "Install an encrypted snapshot in an empty igy home",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load(cmd.Context())
			if err != nil {
				return err
			}
			return vault.Import(cmd.Context(), args[0], cfg.Paths.VaultDB)
		},
	}
}
