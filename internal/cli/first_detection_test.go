//go:build darwin || linux

package cli_test

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

func TestFirstDetectionPreservesSurroundingBytes(t *testing.T) {
	const format = `C:\Users\x\%s\docs | /srv/%s/file | "%s" | '%s' | [%s] | C:\Users\x\%[1]s_backup`
	values := []string{"fake7@example.invalid", "010-1234-5678", "quoted@example.org", "4111-1111-1111-1111", "900101-1234567"}
	text := fmt.Sprintf(format, values[0], values[1], values[2], values[3], values[4])
	for _, surface := range []string{"argv", "pipe", "omo", "omo-result", "claude-post", "claude", "codex"} {
		t.Run(surface, func(t *testing.T) {
			initialize(t)
			got := firstDelivery(t, surface, text)
			v := opened(t)
			spans := token.Scan(got)
			require.Len(t, spans, len(values)+1, got)
			require.Equal(t, spans[0].Token, spans[len(values)].Token)
			spans = spans[:len(values)]
			handles := make([]string, len(spans))
			for i, span := range spans {
				require.NoError(t, span.Err)
				handles[i] = got[span.Start:span.End]
				stored, err := v.Resolve(t.Context(), handles[i])
				require.NoError(t, err)
				require.Equal(t, vault.Result{Status: vault.Live, Value: values[i]}, stored)
			}
			require.Equal(t, fmt.Sprintf(format, handles[0], handles[1], handles[2], handles[3], handles[4]), got)
			require.Equal(t, got, firstDelivery(t, surface, text), "saved-value replay")
		})
	}
}

func TestFreshNormalizedCopy(t *testing.T) {
	const text = "use USER@example.org; prior ...user@example.org_backup"
	for _, surface := range []string{"argv", "pipe", "omo", "omo-result", "claude-post", "claude", "codex"} {
		t.Run(surface, func(t *testing.T) {
			initialize(t)
			got := firstDelivery(t, surface, text)
			h, err := opened(t).Lookup(t.Context(), token.EMAIL, "USER@example.org")
			require.NoError(t, err)
			want := "use " + h + "; prior ..." + h + "_backup"
			require.Equal(t, want, got)
			require.Equal(t, want, firstDelivery(t, surface, text))
		})
	}
}

func firstDelivery(t *testing.T, surface, text string) string {
	t.Helper()
	dir := t.TempDir()
	switch surface {
	case "argv", "pipe":
		child := filepath.Join(dir, "harness")
		record := filepath.Join(dir, "argv")
		out, err := exec.CommandContext(t.Context(), "go", "build", "-o", child, "../wrap/testdata/harness").CombinedOutput()
		require.NoError(t, err, string(out))
		t.Setenv("FAKE_EXIT", "0")
		t.Setenv("FAKE_TTY", "")
		t.Setenv("FAKE_RECORD", record)
		if surface == "pipe" {
			success(t, text, "run", child)
		} else {
			success(t, "", "run", child, text)
		}
		data, readErr := os.ReadFile(record)
		require.NoError(t, readErr)
		return string(data)
	case "omo":
		payload := fmt.Sprintf(`{"sessionId":"s","event":{"type":"input","text":%q}}`, text)
		var result struct{ Text string }
		require.NoError(t, json.Unmarshal([]byte(success(t, payload, "hook", "omo", "input")), &result))
		return result.Text
	case "omo-result":
		payload := fmt.Sprintf(`{"sessionId":"s","event":{"type":"tool_result","toolName":"bash",`+
			`"toolCallId":"r","content":[{"type":"text","text":%q}]}}`, text)
		var result struct{ Content []struct{ Text string } }
		require.NoError(t, json.Unmarshal([]byte(success(t, payload, "hook", "omo", "tool_result")), &result))
		require.NotEmpty(t, result.Content)
		return result.Content[0].Text
	case "claude-post":
		payload := fmt.Sprintf(`{"session_id":"s","hook_event_name":"PostToolUse","tool_name":"Bash",`+
			`"tool_response":{"stdout":%q,"stderr":"","interrupted":false}}`, text)
		var result struct {
			HookSpecificOutput struct{ UpdatedToolOutput struct{ Stdout string } }
		}
		require.NoError(t, json.Unmarshal([]byte(success(t, payload, "hook", "claude", "PostToolUse")), &result))
		return result.HookSpecificOutput.UpdatedToolOutput.Stdout
	}
	sub, name := "projects", "sample.jsonl"
	if surface == "codex" {
		t.Setenv("CODEX_HOME", dir)
		sub, name = "sessions", "rollout-1000-00000000-0000-0000-0000-000000000001.jsonl"
	} else {
		t.Setenv("CLAUDE_CONFIG_DIR", dir)
	}
	require.NoError(t, os.MkdirAll(filepath.Join(dir, sub), 0o700))
	path := filepath.Join(dir, sub, name)
	require.NoError(t, os.WriteFile(path, fmt.Appendf(nil, "{\"text\":%q}\n", text), 0o600))
	require.Contains(t, success(t, "", "scrub", surface, "--offline"), "changed")
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var record struct{ Text string }
	require.NoError(t, json.Unmarshal(data, &record))
	require.Empty(t, success(t, "", "scrub", surface, "--offline"))
	return record.Text
}
