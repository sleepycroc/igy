package cli

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCodexEventAndExitScrubRollouts(t *testing.T) {
	codexEnv(t)
	igy(t, "", "init")
	handle := igy(t, codexKey, "add", "--type", "KEY")
	dir := filepath.Join(os.Getenv("CODEX_HOME"), "sessions", "2026", "12", "21")
	require.NoError(t, os.MkdirAll(dir, 0o700))
	const id = "01a296bd-7d02-7b20-8f40-871ee7064e83"
	path := filepath.Join(dir, "rollout-2026-12-21T12-55-30-"+id+".jsonl")
	raw := `{"type":"CommandExecution","command":"printf ` + codexKey + `"}` + "\n"
	start := time.Now()
	for _, phase := range []string{"hook", "exit"} {
		require.NoError(t, os.WriteFile(path, []byte(raw), 0o600))
		if phase == "hook" {
			require.Empty(t, igy(t, codexSample(t, "PostToolUse"), "scrub", "codex", "--hook"))
		} else {
			runExitScrub(t, filepath.Join(dir, "codex"), start)
		}
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		require.JSONEq(t, `{"type":"CommandExecution","command":"printf `+handle+`"}`, string(data), phase)
	}
}
