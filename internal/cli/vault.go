package cli

import "github.com/spf13/cobra"

func newVaultCommand() *cobra.Command {
	cmd := &cobra.Command{Use: "vault", Short: "Manage encrypted snapshots"}
	cmd.AddCommand(newVaultExportCommand(), newVaultImportCommand())
	return cmd
}
