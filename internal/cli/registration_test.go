package cli_test

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Keep a connection open across commands so the WAL contains the initial add.
func vaultHashes(t *testing.T) [2][sha256.Size]byte {
	t.Helper()
	var hashes [2][sha256.Size]byte
	for i, name := range []string{"vault.db", "vault.db-wal"} {
		data, err := os.ReadFile(filepath.Join(os.Getenv("IGY_HOME"), name))
		require.NoError(t, err)
		require.NotEmpty(t, data)
		hashes[i] = sha256.Sum256(data)
	}
	return hashes
}

func TestImportKeepsRefusalBeforeLongLine(t *testing.T) {
	initialize(t)
	opened(t)
	handle := success(t, "user@example.org", "add")
	path := filepath.Join(t.TempDir(), ".env")
	for _, size := range []int{65536, 1 << 20} {
		data := "FIRST=first@example.org\nSECOND=USER@example.org\n#" + strings.Repeat("x", size-1) + "\n"
		require.NoError(t, os.WriteFile(path, []byte(data), 0o600))
		before := vaultHashes(t)
		r := execute(t, "", "import", path)
		require.Error(t, r.err)
		require.Empty(t, r.out)
		require.Contains(t, r.diagnostic, "[igy]")
		require.Contains(t, r.diagnostic, "line 2")
		require.Contains(t, r.diagnostic, "only the stored spelling is masked")
		require.NotContains(t, r.diagnostic, "@example.org")
		_, tail, ok := strings.Cut(r.diagnostic, handle)
		require.True(t, ok)
		if size == 1<<20 {
			require.Contains(t, tail, "line 3")
			require.Contains(t, tail, "too long")
		}
		require.Equal(t, before, vaultHashes(t))
	}
}

func TestAddRefusesAlternateSpellingWithoutWriting(t *testing.T) {
	initialize(t)
	opened(t)
	const original, alternate = "1-202-555-0175", "12025550175"
	handle := success(t, original, "add", "--type", "PHONE")
	require.Equal(t, handle, success(t, original, "add", "--type", "PHONE"))
	before := vaultHashes(t)

	r := execute(t, alternate, "add", "--type", "PHONE", "--label", "replacement")
	require.Error(t, r.err)
	require.Empty(t, r.out)
	require.Contains(t, r.diagnostic, "[igy]")
	require.Contains(t, r.diagnostic, handle)
	require.Contains(t, r.diagnostic, "only the stored spelling is masked")
	require.NotContains(t, r.diagnostic, original)
	require.NotContains(t, r.diagnostic, alternate)
	require.Equal(t, before, vaultHashes(t))
}

func TestImportRefusesAllAlternateSpellingsWithoutWriting(t *testing.T) {
	initialize(t)
	opened(t)
	handle := success(t, "user@example.org", "add")
	path := filepath.Join(t.TempDir(), ".env")
	const data = "FIRST=new@example.org\nSECOND=USER@example.org\nTHIRD=NEW@example.org\n"
	require.NoError(t, os.WriteFile(path, []byte(data), 0o600))
	before := vaultHashes(t)

	r := execute(t, "", "import", path)
	require.Error(t, r.err)
	require.Empty(t, r.out)
	require.Contains(t, r.diagnostic, "[igy]")
	require.Contains(t, r.diagnostic, handle)
	require.Contains(t, r.diagnostic, "line 2")
	require.Contains(t, r.diagnostic, "line 3")
	require.Contains(t, r.diagnostic, "conflicts with line 1")
	require.Contains(t, r.diagnostic, "only the stored spelling is masked")
	require.NotContains(t, r.diagnostic, "@example.org")
	require.Equal(t, before, vaultHashes(t))
}
