package cli

import (
	"bufio"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

func newDeleteCommand() *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use: "delete <token>", Short: "Permanently delete a value from this vault",
		Args: cobra.ExactArgs(1),
		RunE: unlocked(func(cmd *cobra.Command, v *vault.Vault, args []string) error {
			if _, err := token.Parse(args[0]); err != nil {
				return err
			}
			if !yes {
				if err := confirmDelete(cmd, args[0]); err != nil {
					return err
				}
			}
			if err := v.Delete(cmd.Context(), args[0]); err != nil {
				return fmt.Errorf("delete token: %w", err)
			}
			_, err := fmt.Fprintln(cmd.OutOrStdout(), "Deleted from igy. The key is not revoked at the provider.")
			return err
		}),
	}
	cmd.Flags().BoolVar(&yes, "yes", false, "Confirm deletion without prompting")
	return cmd
}

func confirmDelete(cmd *cobra.Command, handle string) error {
	if _, err := fmt.Fprintf(cmd.ErrOrStderr(), "Delete %s permanently? [y/N] ", handle); err != nil {
		return err
	}
	scanner := bufio.NewScanner(cmd.InOrStdin())
	if scanner.Scan() {
		switch strings.ToLower(strings.TrimSpace(scanner.Text())) {
		case "y", "yes":
			return nil
		}
	}
	return errors.Join(errors.New("deletion cancelled"), scanner.Err())
}
