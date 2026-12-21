package cli

import "github.com/spf13/cobra"

func newVaultCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use: "vault", Short: "Manage encrypted snapshots",
		Args: cobra.ExactArgs(0),
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}
	cmd.AddCommand(newVaultExportCommand(), newVaultImportCommand())
	return cmd
}
