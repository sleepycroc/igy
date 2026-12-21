package cli

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

// Keep the wire fields independent of future changes to vault metadata.
type listing struct {
	Created       time.Time  `json:"created"`
	LastUserInput time.Time  `json:"last_user_input,omitzero"`
	LastAIOutput  time.Time  `json:"last_ai_output,omitzero"`
	DeletedAt     time.Time  `json:"deleted_at,omitzero"`
	Token         string     `json:"token"`
	Type          token.Type `json:"type"`
	Provider      string     `json:"provider"`
	Evidence      string     `json:"evidence"`
	Label         string     `json:"label"`
}

func newListCommand() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use: "list", Short: "List tokens and public metadata, including deleted tokens",
		Args: cobra.ExactArgs(0),
		RunE: unlocked(func(cmd *cobra.Command, v *vault.Vault, _ []string) error {
			rows, err := v.List(cmd.Context())
			if err != nil {
				return fmt.Errorf("list tokens: %w", err)
			}
			out := cmd.OutOrStdout()
			if asJSON {
				items := make([]listing, len(rows))
				for i, m := range rows {
					items[i] = listing{
						Created: m.Created, LastUserInput: m.LastUserInput, LastAIOutput: m.LastAIOutput,
						DeletedAt: m.DeletedAt, Token: m.Token, Type: m.Type,
						Provider: m.Provider, Evidence: m.Evidence, Label: m.Label,
					}
				}
				return json.NewEncoder(out).Encode(items)
			}
			for _, m := range rows {
				state := vault.Live
				if !m.DeletedAt.IsZero() {
					state = vault.Deleted
				}
				if _, err = fmt.Fprintf(out, "%s\t%s\t%q\t%q\t%s\n",
					m.Token, state, m.Provider, m.Label, m.Created.Format(time.RFC3339)); err != nil {
					return err
				}
			}
			return nil
		}),
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Print a JSON array")
	return cmd
}
