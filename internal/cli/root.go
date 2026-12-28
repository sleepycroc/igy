// Package cli defines the igy command line.
package cli

import (
	"github.com/spf13/cobra"

	"github.com/sleepycroc/igy/internal/adapter"
	"github.com/sleepycroc/igy/internal/adapter/claude"
	"github.com/sleepycroc/igy/internal/adapter/codex"
	"github.com/sleepycroc/igy/internal/adapter/omo"
)

func harnesses() adapter.Registry {
	return adapter.Registry{claude.New(), codex.New(), omo.New()}
}

// NewRootCommand builds a fresh command tree for one invocation.
func NewRootCommand() *cobra.Command {
	return newRoot(harnesses())
}

func newRoot(registry adapter.Registry) *cobra.Command {
	root := &cobra.Command{
		Use:          "igy",
		SilenceUsage: true,
	}
	root.AddCommand(
		newVersionCommand(), newInitCommand(), newAddCommand(), newListCommand(),
		newDeleteCommand(), newImportCommand(), newIgnoreCommand(), newVaultCommand(), newRecoverCommand(),
		newScrubCommand(),
		newRunCommand(),
		newHookCommand(registry), newSetupCommand(registry), newStatusCommand(registry),
		newProxyCommand(), newMCPCommand(),
	)
	return root
}
