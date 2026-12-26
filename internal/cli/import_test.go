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

func TestImportKeepsDotenvValueAndType(t *testing.T) {
	initialize(t)
	path := filepath.Join(t.TempDir(), ".env")
	v := opened(t)
	for _, tc := range []struct {
		line, value string
		kind        token.Type
	}{
		{"export API_KEY = Mango94", "Mango94", token.KEY},
		{"export DB_PASSWORD = Fig92", "Fig92", token.PW},
		{"export API_KEY= Acorn98", "Acorn98", token.KEY},
		{"export DB_PASSWORD=long plain phrase # note", "long plain phrase", token.PW},
		{"API_KEY=Harbor&&Cliff57", "Harbor&&Cliff57", token.KEY},
		{"DB_PASSWORD=Ivy44||Yew55", "Ivy44||Yew55", token.PW},
		{`PASSWORD="-Tango93"`, "-Tango93", token.PW},
		{"API_KEY=Opal88#note", "Opal88", token.KEY},
	} {
		t.Run(tc.line, func(t *testing.T) {
			require.NoError(t, os.WriteFile(path, []byte(tc.line+"\n"), 0o600))
			out := success(t, "", "import", path)
			_, h, ok := strings.Cut(out, " -> ")
			require.True(t, ok, out)
			parsed, err := token.Parse(h)
			require.NoError(t, err)
			require.Equal(t, tc.kind, parsed.Type())
			got, err := v.Resolve(t.Context(), h)
			require.NoError(t, err)
			require.Equal(t, vault.Result{Status: vault.Live, Value: tc.value}, got)
		})
	}
}

func TestImportPaddedKeyPreservesIdentityAndDeletion(t *testing.T) {
	const key = "sk-proj-FAKEpadded"
	for _, tc := range []struct {
		name, line string
		deleted    bool
	}{
		{"alternate", `export OPENAI_API_KEY="  ` + key + `  " # test`, false},
		{"denied", `export OPENAI_API_KEY="  ` + key + `  " # test`, true},
		{"escaped padding", `OPENAI_API_KEY="\t` + key + `\t"`, true},
		{"password variable", `DB_PASSWORD='  ` + key + `  '`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			initialize(t)
			handle := success(t, key, "add")
			if tc.deleted {
				success(t, "", "delete", "--yes", handle)
			}
			before := success(t, "", "list", "--json")
			path := filepath.Join(t.TempDir(), ".env")
			require.NoError(t, os.WriteFile(path, []byte(tc.line), 0o600))

			r := execute(t, "", "import", path)
			if tc.deleted {
				require.ErrorIs(t, r.err, vault.ErrDenied)
				require.Empty(t, r.out)
			} else {
				require.ErrorContains(t, r.err, handle)
				require.Empty(t, r.out)
				require.NotContains(t, r.diagnostic, key)
			}
			require.Equal(t, before, success(t, "", "list", "--json"))
		})
	}
}

func TestImportResolvesCompletePasswordBytes(t *testing.T) {
	initialize(t)
	path := filepath.Join(t.TempDir(), ".env")
	v := opened(t)
	for _, tc := range []struct{ name, line, want string }{
		{"padded email", `export DB_PASSWORD = "  fake@example.org  " # comment`, "  fake@example.org  "},
		{"embedded key", `DB_PASSWORD='prefix:sk-proj-FAKE:suffix'`, "prefix:sk-proj-FAKE:suffix"},
		{"escaped quote", `DB_PASSWORD="a\"b#c\\d" # comment`, `a"b#c\d`},
		{"escaped hash", `DB_PASSWORD=unquoted\#text # ignored`, "unquoted#text"},
		{"literal", `DB_PASSWORD='a\b#$HOME'`, `a\b#$HOME`},
		{"exact email password", `DB_PASSWORD=user@example.org`, "user@example.org"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, os.WriteFile(path, []byte(tc.line+"\n"), 0o600))
			out := success(t, "", "import", path)
			handle, ok := strings.CutPrefix(out, "DB_PASSWORD -> ")
			require.True(t, ok)
			got, err := v.Resolve(t.Context(), handle)
			require.NoError(t, err)
			require.Equal(t, vault.Result{Status: vault.Live, Value: tc.want}, got)
			parsed, err := token.Parse(handle)
			require.NoError(t, err)
			require.Equal(t, token.PW, parsed.Type())
		})
	}
}

func TestImportRejectsMalformedQuotesWithoutSavingAPrefix(t *testing.T) {
	initialize(t)
	path := filepath.Join(t.TempDir(), ".env")
	for _, line := range []string{`DB_PASSWORD="fake`, `DB_PASSWORD="fake"suffix`} {
		require.NoError(t, os.WriteFile(path, []byte("# first\n"+line), 0o600))
		r := execute(t, "", "import", path)
		require.ErrorContains(t, r.err, "line 2")
		require.NotContains(t, r.diagnostic, "fake")
		require.Empty(t, r.out)
		require.JSONEq(t, "[]", success(t, "", "list", "--json"))
	}
}
