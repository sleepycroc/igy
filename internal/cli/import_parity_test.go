package cli_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

// Run the same stream and expectations on main as on the issue branch.
// Handles are random, so compare the entries they resolve to, in input order.
func TestImportCredentialParity(t *testing.T) {
	const pat = "ghp_" + "Ab7Ab7Ab7Ab7Ab7Ab7Ab7Ab7Ab7Ab7Ab7xXx"
	const stream = `API_KEY=Brick7>Oak93
DB_PASSWORD=-Tango93
SECRET_BYPASS=Willow76
DB_PASSWORD=secret
DB_PASSWORD_FILE=Birch77
DB_PASSWORD=Cedar88#comment
API_KEY=` + pat + "\n"
	want := []struct {
		name, value string
		kind        token.Type
	}{
		{"API_KEY", "Brick7>Oak93", token.KEY},
		{"DB_PASSWORD", "-Tango93", token.PW},
		{"SECRET_BYPASS", "Willow76", token.KEY},
		{"DB_PASSWORD", "secret", token.PW},
		{"DB_PASSWORD_FILE", "Birch77", token.PW},
		{"DB_PASSWORD", "Cedar88", token.PW},
		{"API_KEY", pat, token.KEY},
	}
	initialize(t)
	path := filepath.Join(t.TempDir(), ".env")
	require.NoError(t, os.WriteFile(path, []byte(stream), 0o600))
	lines := strings.Split(success(t, "", "import", path), "\n")
	require.Len(t, lines, len(want))
	v := opened(t)
	entries, err := v.List(t.Context())
	require.NoError(t, err)
	require.Len(t, entries, len(want))
	for i, row := range want {
		name, h, ok := strings.Cut(lines[i], " -> ")
		require.True(t, ok, lines[i])
		require.Equal(t, row.name, name)
		id, parseErr := token.Parse(h)
		require.NoError(t, parseErr)
		require.Equal(t, row.kind, id.Type())
		got, resolveErr := v.Resolve(t.Context(), h)
		require.NoError(t, resolveErr)
		require.Equal(t, vault.Result{Status: vault.Live, Value: row.value}, got)
		t.Logf("%s: %s, exact value matched", name, row.kind)
	}
}
