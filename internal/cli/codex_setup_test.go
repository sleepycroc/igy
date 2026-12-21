package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/BurntSushi/toml"
	"github.com/stretchr/testify/require"
)

func TestCodexSetupRoutesAndRestoresOriginalFiles(t *testing.T) {
	codexEnv(t)
	dir := os.Getenv("CODEX_HOME")
	cfg, hooks := filepath.Join(dir, "config.toml"), filepath.Join(dir, "hooks.json")
	const original = "model='gpt-5.4'\n[features]\n# keep\n"
	const prior = `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"echo done"}]}]}}`
	require.NoError(t, os.WriteFile(cfg, []byte(original), 0o600))
	require.NoError(t, os.WriteFile(hooks, []byte(prior), 0o600))
	for range 2 {
		require.Contains(t, igy(t, "", "setup", "--harness", "codex"), "igy proxy --mode mask-only")
	}
	data, err := os.ReadFile(cfg)
	require.NoError(t, err)
	var doc struct {
		Providers map[string]struct {
			Base string `toml:"base_url"`
		} `toml:"model_providers"`
		Model    string
		Provider string `toml:"model_provider"`
	}
	_, err = toml.Decode(string(data), &doc)
	require.NoError(t, err)
	require.Equal(t, "gpt-5.4", doc.Model)
	require.Equal(t, "http://127.0.0.1:8080/v1", doc.Providers[doc.Provider].Base)
	data, err = os.ReadFile(hooks)
	require.NoError(t, err)
	var config struct {
		Hooks map[string][]struct{ Hooks []struct{ Command string } }
	}
	require.NoError(t, json.Unmarshal(data, &config))
	require.Len(t, config.Hooks["Stop"], 2)
	require.Equal(t, "echo done", config.Hooks["Stop"][0].Hooks[0].Command)
	for _, event := range []string{"Stop", "PostToolUse", "UserPromptSubmit", "SessionEnd"} {
		groups := config.Hooks[event]
		group := groups[len(groups)-1].Hooks
		require.Equal(t, "igy scrub codex --hook", group[len(group)-1].Command)
	}
	shim := filepath.Join(dir, "igy-bin", "codex")
	t.Setenv("PATH", filepath.Dir(shim))
	require.Contains(t, igy(t, "", "status"), "tier=basic; restore=hook; igy proxy --mode mask-only; wrapper=on (codex")
	igy(t, "", "setup", "--harness", "codex", "--remove")
	assertContents(t, cfg, original)
	assertContents(t, hooks, prior)
	require.NoFileExists(t, shim)
}

func TestCodexSetupRefusesProviderConflictBeforeInstallingHooks(t *testing.T) {
	codexEnv(t)
	dir := os.Getenv("CODEX_HOME")
	path := filepath.Join(dir, "config.toml")
	const original = `model_provider="other"`
	require.NoError(t, os.WriteFile(path, []byte(original), 0o600))
	root := NewRootCommand()
	root.SetArgs([]string{"setup", "--harness", "codex"})
	root.SetErr(&bytes.Buffer{})
	require.ErrorContains(t, root.ExecuteContext(t.Context()), "conflicting provider")
	require.NoFileExists(t, filepath.Join(dir, "hooks.json"))
	assertContents(t, path, original)
}
