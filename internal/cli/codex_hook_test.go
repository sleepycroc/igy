package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var codexKey = "sk-proj-" + strings.Repeat("FAKEcodex", 4) + "0000"

func codexEnv(t *testing.T) {
	t.Helper()
	t.Setenv("CODEX_HOME", t.TempDir())
	t.Setenv("IGY_HOME", t.TempDir())
	t.Setenv("IGY_MASTER_KEY", "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=")
}

func codexSample(t *testing.T, event string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "design", "hook-samples", "codex", event+".json"))
	require.NoError(t, err)
	return string(data)
}

func TestCodexHookSamples(t *testing.T) {
	codexEnv(t)
	igy(t, "", "init")
	prompt := igy(t, codexSample(t, "UserPromptSubmit"), "hook", "codex", "UserPromptSubmit")
	require.Contains(t, prompt, "additionalContext")
	require.NotContains(t, prompt, "010-0000-0000")
	for _, event := range []string{"PreToolUse", "PostToolUse"} {
		wire := igy(t, codexSample(t, event), "hook", "codex", event)
		require.JSONEq(t, `{"hookSpecificOutput":{"hookEventName":"`+event+`"}}`, wire)
	}
}

func TestCodexRewritesOnlyExecutionAndCorrelatesPostContext(t *testing.T) {
	codexEnv(t)
	igy(t, "", "init")
	handle := igy(t, codexKey, "add", "--type", "KEY")
	pre := strings.Replace(codexSample(t, "PreToolUse"), "TOKEN", handle, 1)
	wire := igy(t, pre, "hook", "codex", "PreToolUse")
	require.JSONEq(t, `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow",`+
		`"updatedInput":{"command":"printf `+
		codexKey+` > witness; cat fixture"}}}`, wire)

	post := strings.Replace(codexSample(t, "PostToolUse"), "RAW_RESULT", codexKey, 1)
	other := strings.Replace(post, "call_probe", "other", 1)
	require.NotContains(t, igy(t, other, "hook", "codex", "PostToolUse"), "[igy] restored:")
	wire = igy(t, post, "hook", "codex", "PostToolUse")
	var reply struct {
		HookSpecificOutput struct{ AdditionalContext string }
	}
	require.NoError(t, json.Unmarshal([]byte(wire), &reply))
	require.Contains(t, reply.HookSpecificOutput.AdditionalContext, "[igy] restored: "+handle)
	require.NotContains(t, wire, codexKey)
	require.NotContains(t, wire, "updatedToolOutput")
	require.NotContains(t, wire, `"block"`)
}

func TestCodexDeniesInvalidInputsAndVaultFailures(t *testing.T) {
	codexEnv(t)
	igy(t, "", "init")
	handle := igy(t, codexKey, "add", "--type", "KEY")
	pre := strings.Replace(codexSample(t, "PreToolUse"), "TOKEN", handle, 1)
	for _, raw := range []string{
		`{`, strings.Replace(pre, `"command"`, `"cmd"`, 1),
		strings.Replace(pre, "Bash", "WebFetch", 1),
		strings.Replace(pre, handle, "⟦KEY:invalid⟧", 1),
	} {
		wire := igy(t, raw, "hook", "codex", "PreToolUse")
		require.Contains(t, wire, `"permissionDecision":"deny"`)
		require.NotContains(t, wire, "updatedInput")
	}
	t.Setenv("IGY_HOME", t.TempDir())
	wire := igy(t, pre, "hook", "codex", "PreToolUse")
	require.Contains(t, wire, `"permissionDecision":"deny"`)
	require.Contains(t, wire, hookFailure)
	post := igy(t, codexSample(t, "PostToolUse"), "hook", "codex", "PostToolUse")
	require.JSONEq(t, `{"decision":"block","reason":"`+hookFailure+`"}`, post)
}
