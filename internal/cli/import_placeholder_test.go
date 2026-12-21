package cli_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/vault"
)

func TestImportReportsPlaceholdersWithoutRegisteringThem(t *testing.T) {
	initialize(t)
	success(t, "existing@example.org", "add")
	before := success(t, "", "list", "--json")
	path := filepath.Join(t.TempDir(), ".env")
	const data = `DB_PASSWORD=<user@example.org>
API_KEY="  YOUR-sk-proj-EXAMPLE  "
QUOTE_PASSWORD="prefix\"${DB_SECRET}"
HASH_PASSWORD=prefix\#${DB_SECRET}
TOKEN=sk-proj-FAKE${REF}
SECRET=$NAME
WINDOWS_PASSWORD=prefix%REF%
WRAPPED=⟦KEY:openai_test_7f3aQ⟧
DB_PASSWORD="change_me"
EMPTY=
PORT=42
`
	require.NoError(t, os.WriteFile(path, []byte(data), 0o600))

	out := success(t, "", "import", path)
	assert.Equal(t, before, success(t, "", "list", "--json"))
	require.Equal(t, `DB_PASSWORD: skipped (placeholder)
API_KEY: skipped (placeholder)
QUOTE_PASSWORD: skipped (placeholder)
HASH_PASSWORD: skipped (placeholder)
TOKEN: skipped (placeholder)
SECRET: skipped (placeholder)
WINDOWS_PASSWORD: skipped (placeholder)
WRAPPED: skipped (placeholder)
DB_PASSWORD: skipped (placeholder)`, out)
}

func TestImportLiteralDollarsRemainPasswordBytes(t *testing.T) {
	initialize(t)
	path := filepath.Join(t.TempDir(), ".env")
	v := opened(t)
	for _, tc := range []struct{ raw, want string }{
		{`'prefix${SECRET}'`, `prefix${SECRET}`},
		{`"escaped\${SECRET}"`, `escaped${SECRET}`},
		{`escaped\$NAME # ${COMMENT}`, `escaped$NAME`},
		{`"amount$123"`, `amount$123`},
	} {
		require.NoError(t, os.WriteFile(path, []byte("DB_PASSWORD="+tc.raw), 0o600))
		out := success(t, "", "import", path)
		handle, ok := strings.CutPrefix(out, "DB_PASSWORD -> ")
		require.True(t, ok)
		got, err := v.Resolve(t.Context(), handle)
		require.NoError(t, err)
		require.Equal(t, vault.Result{Status: vault.Live, Value: tc.want}, got)
	}
}
