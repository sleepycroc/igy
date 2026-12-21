package scrub_test

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/cli"
	"github.com/sleepycroc/igy/internal/config"
	"github.com/sleepycroc/igy/internal/keystore"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

func project(t *testing.T) string {
	t.Helper()
	t.Setenv("IGY_HOME", t.TempDir())
	home := t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", home)
	cfg, err := config.Load(t.Context())
	require.NoError(t, err)
	key := keystore.WrappingKey{1}
	t.Setenv("IGY_MASTER_KEY", base64.StdEncoding.EncodeToString(key[:]))
	v, err := (vault.Options{}).Create(t.Context(), cfg.Paths.VaultDB, vault.Keys{Master: key, Recovery: keystore.WrappingKey{2}})
	require.NoError(t, err)
	_, err = v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: "RESTORED"})
	require.NoError(t, err)
	require.NoError(t, v.Close())
	p := filepath.Join(home, "projects", "encoded-RESTORED")
	require.NoError(t, os.MkdirAll(p, 0o700))
	return p
}

func invoke(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := cli.NewRootCommand()
	var out bytes.Buffer
	cmd.SetErr(&out)
	cmd.SetOut(&out)
	cmd.SetArgs(append([]string{"scrub", "claude"}, args...))
	err := cmd.ExecuteContext(t.Context())
	return out.String(), err
}

func TestEmptySessionNeverSelectsAll(t *testing.T) {
	p := project(t)
	const raw = "\"RESTORED\"\n"
	for _, name := range []string{"one", "two"} {
		require.NoError(t, os.WriteFile(filepath.Join(p, name+".jsonl"), []byte(raw), 0o600))
	}
	_, err := invoke(t, "--session=", "--offline")
	require.ErrorContains(t, err, "session")
	for _, name := range []string{"one", "two"} {
		v, e := os.ReadFile(filepath.Join(p, name+".jsonl"))
		require.NoError(t, e)
		require.Equal(t, raw, string(v))
	}
	t.Setenv("IGY_HOME", filepath.Join(p, "absent"))
	_, err = invoke(t, "--session=")
	require.ErrorContains(t, err, "session")
}

func TestReportsNeverExposeLocatorOrWrappedError(t *testing.T) {
	p := project(t)
	path := filepath.Join(p, "RESTORED.jsonl")
	// The unterminated last record is deferred to the appender.
	raw := "\"ghp_FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE\"\n" + "\"RESTORED\"\nnot-json\n\"RESTORED"
	require.NoError(t, os.WriteFile(path, []byte(raw), 0o600))
	out, err := invoke(t)
	require.NoError(t, err)
	for _, group := range []string{"changed ", "deferred ", "unscrubbed "} {
		require.Contains(t, out, group)
	}
	require.NotContains(t, out, "RESTORED")
	out, err = invoke(t, "--session", path+"-absent", "--offline")
	require.Error(t, err)
	require.NotContains(t, out+err.Error(), "RESTORED")
	t.Setenv("IGY_HOME", filepath.Join(p, "no-vault"))
	out, err = invoke(t)
	require.Error(t, err)
	require.NotContains(t, out+err.Error(), "RESTORED")
}
