package cli

import (
	"context"
	"time"

	"github.com/spf13/cobra"

	"github.com/sleepycroc/igy/internal/config"
	"github.com/sleepycroc/igy/internal/mcp"
	"github.com/sleepycroc/igy/internal/vault"
)

func newMCPCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "mcp",
		Short: "Serve a read-only token listing to MCP clients over stdio",
		Long: "Serve a read-only token listing to MCP clients over stdio. " +
			"It reads public metadata only, never unlocks the vault and never returns real values.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := config.Load(cmd.Context())
			if err != nil {
				return err
			}
			server := mcp.Server{
				Version: version,
				Log:     cmd.ErrOrStderr(),
				List: func(ctx context.Context) ([]mcp.Entry, error) {
					return listEntries(ctx, cfg.Paths.VaultDB)
				},
			}
			return server.Serve(cmd.Context(), cmd.InOrStdin(), cmd.OutOrStdout())
		},
	}
}

func listEntries(ctx context.Context, path string) ([]mcp.Entry, error) {
	rows, err := vault.ListMetadata(ctx, path)
	if err != nil {
		return nil, err
	}
	entries := make([]mcp.Entry, len(rows))
	for i, m := range rows {
		state := vault.Live
		if !m.DeletedAt.IsZero() {
			state = vault.Deleted
		}
		entries[i] = mcp.Entry{
			Token: m.Token, Type: string(m.Type), Provider: m.Provider, Label: m.Label, State: string(state),
			Created: stamp(m.Created), LastUserInput: stamp(m.LastUserInput),
			LastAIOutput: stamp(m.LastAIOutput), DeletedAt: stamp(m.DeletedAt),
		}
	}
	return entries, nil
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}
