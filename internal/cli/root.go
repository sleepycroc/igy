// Package cli defines the igy command line.
package cli

import "github.com/spf13/cobra"

// NewRootCommand builds a fresh command tree for one invocation.
func NewRootCommand() *cobra.Command {
	root := &cobra.Command{
		Use:          "igy",
		SilenceUsage: true,
	}
	root.AddCommand(
		newVersionCommand(), newInitCommand(), newAddCommand(), newListCommand(),
		newDeleteCommand(), newImportCommand(), newIgnoreCommand(), newVaultCommand(), newRecoverCommand(),
		newScrubCommand(),
		newRunCommand(),
	)
	return root
}
