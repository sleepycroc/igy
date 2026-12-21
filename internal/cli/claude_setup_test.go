package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/adapter/claude"
)

func TestClaudeSetupInstallsHooksRouteAndShimReversibly(t *testing.T) {
	claudeEnv(t)
	dir := os.Getenv("CLAUDE_CONFIG_DIR")
	settings := filepath.Join(dir, "settings.json")
	const original = `{"model":"opus","hooks":{"Stop":[{"hooks":[{"type":"command","command":"say done"}]}]}}`
	require.NoError(t, os.WriteFile(settings, []byte(original), 0o600))

	require.Contains(t, igy(t, "", "setup", "--harness", "claude"), "first on PATH")
	var doc struct {
		Hooks map[string][]struct {
			Hooks []struct {
				Command, OnFailure string
				Args               []string
			}
		}
		Env   map[string]string
		Model string
	}
	data, err := os.ReadFile(settings)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &doc))
	require.Equal(t, "opus", doc.Model)
	require.Equal(t, "http://127.0.0.1:8080", doc.Env["ANTHROPIC_BASE_URL"])
	require.Equal(t, "say done", doc.Hooks["Stop"][0].Hooks[0].Command)
	require.Equal(t, []string{"scrub", "claude", "--hook"}, doc.Hooks["Stop"][1].Hooks[0].Args)
	pre := doc.Hooks["PreToolUse"][0].Hooks[0]
	require.Equal(t, []string{"hook", "claude", "PreToolUse"}, pre.Args)
	require.Equal(t, "block", pre.OnFailure)
	for _, event := range []string{"UserPromptSubmit", "PostToolUse", "SessionEnd"} {
		args := make([]string, 0, len(doc.Hooks[event][0].Hooks))
		for _, h := range doc.Hooks[event][0].Hooks {
			args = append(args, strings.Join(h.Args, " "))
		}
		require.Contains(t, args, "scrub claude --hook", event)
	}

	shim := filepath.Join(dir, "igy-bin", "claude")
	info, err := os.Stat(shim)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o700), info.Mode().Perm())
	require.Contains(t, igy(t, "", "status"), "wrapper=off")
	t.Setenv("PATH", filepath.Dir(shim)+string(os.PathListSeparator)+os.Getenv("PATH"))
	require.Contains(t, igy(t, "", "status"), "wrapper=on")
	genuine, err := os.ReadFile(shim)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(shim, []byte("#!/bin/sh\necho unwrapped-control\n"), 0o700))
	status := igy(t, "", "status")
	require.Contains(t, status, "wrapper=changed")
	require.NotContains(t, status, "wrapper=on")
	require.NoError(t, os.WriteFile(shim, genuine, 0o700))

	igy(t, "", "setup", "--harness", "claude", "--remove")
	assertContents(t, settings, original)
	require.NoFileExists(t, shim)
}

func TestClaudeHonorsDisableAllHooks(t *testing.T) {
	claudeEnv(t)
	settings := filepath.Join(os.Getenv("CLAUDE_CONFIG_DIR"), "settings.json")
	const disabled = `{"disableAllHooks":true}`
	require.NoError(t, os.WriteFile(settings, []byte(disabled), 0o600))
	root := NewRootCommand()
	root.SetOut(&bytes.Buffer{})
	root.SetErr(&bytes.Buffer{})
	root.SetArgs([]string{"setup", "--harness", "claude"})
	require.ErrorIs(t, root.ExecuteContext(t.Context()), claude.ErrHooksDisabled)
	assertContents(t, settings, disabled)
	require.NoFileExists(t, filepath.Join(filepath.Dir(settings), "igy-bin", "claude"))
	require.Contains(t, igy(t, "", "status"), "claude: installed=")
	require.Contains(t, igy(t, "", "status"), "hooks off: disableAllHooks in "+settings)

	require.NoError(t, os.Remove(settings))
	project := t.TempDir()
	t.Chdir(project)
	igy(t, "", "setup", "--harness", "claude")
	require.NoError(t, os.Mkdir(filepath.Join(project, ".claude"), 0o700))
	local := filepath.Join(project, ".claude", "settings.local.json")
	require.NoError(t, os.WriteFile(local, []byte(disabled), 0o600))
	status := igy(t, "", "status")
	require.Contains(t, status, "claude: installed=")
	require.Contains(t, status, "hooks not running (hooks off: disableAllHooks in "+local)
	require.NotContains(t, status, "connected (configuration only)")
	require.Contains(t, igy(t, "", "setup", "--harness", "claude"), "warning: hooks off")
}

func TestClaudeSetupKeepsAnExistingModelEndpoint(t *testing.T) {
	claudeEnv(t)
	settings := filepath.Join(os.Getenv("CLAUDE_CONFIG_DIR"), "settings.json")
	const original = `{"env":{"ANTHROPIC_BASE_URL":"https://gateway.example.invalid"}}`
	require.NoError(t, os.WriteFile(settings, []byte(original), 0o600))
	root := NewRootCommand()
	root.SetErr(&bytes.Buffer{})
	root.SetArgs([]string{"setup", "--harness", "claude"})
	require.ErrorIs(t, root.ExecuteContext(t.Context()), claude.ErrBaseURL)
	assertContents(t, settings, original)
}
