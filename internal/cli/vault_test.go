package cli_test

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestVaultRejectsUnknownSubcommandsButShowsHelpOnRequest(t *testing.T) {
	for _, args := range [][]string{{"vault"}, {"vault", "--help"}} {
		help := success(t, "", args...)
		require.Contains(t, help, "export")
		require.Contains(t, help, "import")
	}
	for _, args := range [][]string{{"vault", "bogus"}, {"vault", "extra", "args"}, {"bogus"}} {
		r := execute(t, "", args...)
		require.Error(t, r.err, args)
		require.Empty(t, r.out)
		require.NotEmpty(t, r.diagnostic)
	}
}
