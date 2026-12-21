package cli_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/cli"
	"github.com/sleepycroc/igy/internal/config"
	"github.com/sleepycroc/igy/internal/keystore"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

type response struct {
	err             error
	out, diagnostic string
}

func execute(t *testing.T, input string, args ...string) response {
	t.Helper()
	var out, diagnostic bytes.Buffer
	root := cli.NewRootCommand()
	root.SetArgs(args)
	root.SetIn(strings.NewReader(input))
	root.SetOut(&out)
	root.SetErr(&diagnostic)
	err := root.ExecuteContext(t.Context())
	return response{err, out.String(), diagnostic.String()}
}

func success(t *testing.T, input string, args ...string) string {
	t.Helper()
	r := execute(t, input, args...)
	require.NoError(t, r.err)
	return strings.TrimSuffix(r.out, "\n")
}

func master(t *testing.T, b byte) {
	t.Helper()
	t.Setenv("IGY_MASTER_KEY", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)))
}

func initialize(t *testing.T) string {
	t.Helper()
	t.Setenv("IGY_HOME", t.TempDir())
	master(t, 1)
	return strings.TrimPrefix(success(t, "", "init"), "Recovery key: ")
}

func opened(t *testing.T) *vault.Vault {
	t.Helper()
	cfg, err := config.Load(t.Context())
	require.NoError(t, err)
	key, err := (keystore.Resolver{LookupEnv: os.LookupEnv}).Resolve(t.Context(), nil)
	require.NoError(t, err)
	v, err := (vault.Options{}).Open(t.Context(), cfg.Paths.VaultDB, key)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, v.Close()) })
	return v
}

func TestExplicitPassphraseCreatesDerivedMasterWithoutKeychain(t *testing.T) {
	t.Setenv("IGY_HOME", t.TempDir())
	master(t, 1)
	const phrase = " fake phrase "
	success(t, phrase+"\n", "init", "--passphrase")
	cfg, err := config.Load(t.Context())
	require.NoError(t, err)
	h, err := vault.ReadHeader(t.Context(), cfg.Paths.VaultDB)
	require.NoError(t, err)
	require.NotNil(t, h.Params)
	key, err := h.Params.Derive([]byte(phrase))
	require.NoError(t, err)
	v, err := (vault.Options{}).Open(t.Context(), cfg.Paths.VaultDB, key)
	require.NoError(t, err)
	require.NoError(t, v.Close())
}

func TestAddPreservesPasswordExceptOneRecordEnding(t *testing.T) {
	initialize(t)
	v := opened(t)
	for _, tc := range []struct{ input, want string }{
		{" \"fake\" \n\n", " \"fake\" \n"},
		{" \"fake\" \r\n", " \"fake\" "},
		{"fake\r", "fake\r"},
	} {
		handle := success(t, tc.input, "add", "--type", "PW")
		result, err := v.Resolve(t.Context(), handle)
		require.NoError(t, err)
		require.Equal(t, vault.Result{Status: vault.Live, Value: tc.want}, result)
	}
}

func TestListOnlyShowsPublicMetadataAndRelabelKeepsToken(t *testing.T) {
	initialize(t)
	require.JSONEq(t, "[]", success(t, "", "list", "--json"))
	const value = "sk-proj-FAKEonly"
	handle := success(t, value, "add", "--label", "openai test")
	require.Contains(t, handle, "⟦KEY:openai_test_")
	require.Equal(t, handle, success(t, value, "add", "--label", "second"))

	text := success(t, "", "list")
	require.Contains(t, text, handle)
	require.Contains(t, text, "second")
	require.NotContains(t, text, value)
	raw := success(t, "", "list", "--json")
	require.NotContains(t, raw, value)
	var rows []struct {
		Created                                time.Time
		Token, Type, Provider, Evidence, Label string
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	require.NoError(t, decoder.Decode(&rows))
	require.Len(t, rows, 1)
	require.Equal(t, handle, rows[0].Token)
	require.Equal(t, "KEY", rows[0].Type)
	require.Equal(t, "openai", rows[0].Provider)
	require.Equal(t, "second", rows[0].Label)
	require.False(t, rows[0].Created.IsZero())
}

func TestImportOnlyDetectedAssignmentValuesAndLeaveFileIntact(t *testing.T) {
	initialize(t)
	path := filepath.Join(t.TempDir(), ".env.test")
	const data = "# fake@example.com\nexport DB_PASSWORD=' fake # pw '\nMAIL=fake@example.org # fake@example.net\nAPI_KEY=xxx\nPORT=42\n"
	require.NoError(t, os.WriteFile(path, []byte(data), 0o600))
	out := success(t, "", "import", path)
	v := opened(t)
	pw, err := v.Lookup(t.Context(), token.PW, " fake # pw ")
	require.NoError(t, err)
	email, err := v.Lookup(t.Context(), token.EMAIL, "fake@example.org")
	require.NoError(t, err)
	require.Equal(t, "DB_PASSWORD -> "+pw+"\nMAIL -> "+email+"\nAPI_KEY: skipped (placeholder)", out)
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, data, string(after))
}

func TestIgnorePersistsTypedDecisionsWithoutRegisteringNewValues(t *testing.T) {
	initialize(t)
	handle := success(t, " fake ", "add", "--type", "PW")
	success(t, "", "ignore", handle)
	success(t, "FAKE@example.org\n", "ignore")
	v := opened(t)
	pw, err := v.Ignored(t.Context(), token.PW, " fake ")
	require.NoError(t, err)
	require.True(t, pw)
	email, err := v.Ignored(t.Context(), token.EMAIL, "fake@example.org")
	require.NoError(t, err)
	require.True(t, email)
	rows, err := v.List(t.Context())
	require.NoError(t, err)
	require.Len(t, rows, 1)
}

func TestDeleteRequiresConfirmationAndDoesNotRevokeProviderKey(t *testing.T) {
	initialize(t)
	for _, yes := range []bool{false, true} {
		value := "sk-proj-FAKEprompt"
		if yes {
			value = "sk-proj-FAKEflag"
		}
		handle := success(t, value, "add")
		args := []string{"delete", handle}
		rejected := execute(t, "no\n", args...)
		require.Error(t, rejected.err)
		require.Contains(t, rejected.diagnostic, handle)
		require.Equal(t, handle, success(t, value, "add"))
		if yes {
			args = append(args, "--yes")
		}
		input := "yes\n"
		if yes {
			input = ""
		}
		require.Contains(t, success(t, input, args...), "not revoked")
		require.ErrorIs(t, execute(t, value, "add").err, vault.ErrDenied)
		require.ErrorIs(t, execute(t, "", "ignore", handle).err, vault.ErrDenied)
		require.Contains(t, success(t, "", "list", "--json"), `"deleted_at"`)
	}
}

func TestRecoverSnapshotUnderReplacementMaster(t *testing.T) {
	recovery := initialize(t)
	handle := success(t, "fake@example.org", "add")
	path := filepath.Join(t.TempDir(), "snapshot")
	success(t, "", "vault", "export", path)
	require.ErrorIs(t, execute(t, "", "vault", "export", path).err, os.ErrExist)
	require.ErrorIs(t, execute(t, "", "vault", "import", path).err, os.ErrExist)
	t.Setenv("IGY_HOME", t.TempDir())
	master(t, 2)
	success(t, "", "vault", "import", path)
	require.Error(t, execute(t, "", "list").err)
	require.Error(t, execute(t, keystore.FormatRecovery(keystore.WrappingKey{}), "recover").err)
	require.Error(t, execute(t, "", "list").err)
	success(t, recovery+"\n", "recover")
	require.Contains(t, success(t, "", "list"), handle)
	master(t, 1)
	require.Error(t, execute(t, "", "list").err)
}

func TestCommandErrorsUseStderrWithoutEchoingInputs(t *testing.T) {
	initialize(t)
	const value = "fake-opaque-value"
	for _, args := range [][]string{
		{"init"},
		{"add", value},
		{"add", "--type", "INVALID"},
		{"add"},
		{"ignore", value},
		{"delete", value},
		{"recover"},
		{"import", filepath.Join(t.TempDir(), "missing")},
	} {
		r := execute(t, value, args...)
		require.Error(t, r.err, args)
		require.Empty(t, r.out)
		require.NotEmpty(t, r.diagnostic)
		require.NotContains(t, r.diagnostic, value)
	}
	require.ErrorContains(t, execute(t, value, "add").err, "--type")
	t.Setenv("IGY_MASTER_KEY", value)
	require.ErrorIs(t, execute(t, "", "list").err, keystore.ErrInvalidKey)
}
