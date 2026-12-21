package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/wrap"
)

func transcript(t *testing.T, session string) string {
	t.Helper()
	return transcriptWith(t, session, fakeClaudeKey)
}

func transcriptWith(t *testing.T, session, value string) string {
	t.Helper()
	path := filepath.Join(os.Getenv("CLAUDE_CONFIG_DIR"), "projects", "-tmp-project", session+".jsonl")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	line := `{"type":"attachment","attachment":{"type":"hook_success","stdout":"printf ` + value + `"}}` + "\n"
	require.NoError(t, os.WriteFile(path, []byte(line), 0o600))
	return path
}

func TestClaudeScrubHookMasksTheNamedSession(t *testing.T) {
	claudeEnv(t)
	igy(t, "", "init")
	handle := igy(t, fakeClaudeKey, "add", "--type", "KEY")
	named, other := transcript(t, "c7cf10d0-named"), transcript(t, "c7cf10d0-other")
	require.Empty(t, igy(t, `{"session_id":"c7cf10d0-named","hook_event_name":"Stop"}`, "scrub", "claude", "--hook"))
	data, err := os.ReadFile(named)
	require.NoError(t, err)
	require.NotContains(t, string(data), fakeClaudeKey)
	require.Contains(t, string(data), handle)
	data, err = os.ReadFile(other)
	require.NoError(t, err)
	require.Contains(t, string(data), fakeClaudeKey)
	require.Empty(t, igy(t, `{"session_id":"not-written-yet"}`, "scrub", "claude", "--hook"))
}

func TestClaudeScrubHookRedactsValuesShorterThanTheirToken(t *testing.T) {
	claudeEnv(t)
	igy(t, "", "init")
	const short = "mock-abcd913"
	igy(t, short, "add", "--type", "KEY", "--label", "live fake key")
	path := transcriptWith(t, "short-session", short)
	before, err := os.ReadFile(path)
	require.NoError(t, err)
	igy(t, `{"session_id":"short-session"}`, "scrub", "claude", "--hook")
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NotContains(t, string(after), short)
	require.Len(t, after, len(before))
	require.True(t, json.Valid(after))
}

func TestRunClaudeScrubsTranscriptsWrittenDuringTheSession(t *testing.T) {
	claudeEnv(t)
	igy(t, "", "init")
	igy(t, fakeClaudeKey, "add", "--type", "KEY")
	before := transcript(t, "earlier")
	old := time.Now().Add(-time.Hour)
	require.NoError(t, os.Chtimes(before, old, old))
	start := time.Now()
	during := transcript(t, "during")
	runExitScrub(t, "claude", start)
	for path, raw := range map[string]bool{before: true, during: false} {
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, raw, bytes.Contains(data, []byte(fakeClaudeKey)), path)
	}
}

func runExitScrub(t *testing.T, program string, start time.Time) {
	t.Helper()
	root := NewRootCommand()
	root.SetContext(t.Context())
	require.NoError(t, withScrubEngine(root, func(e *engine.Engine) error {
		r := wrap.Runner{Engine: e, Notices: &bytes.Buffer{}}
		if err := bindExitScrub(&r, program, start); err != nil {
			return err
		}
		return r.Hook.AfterExit(t.Context(), 0)
	}))
}
