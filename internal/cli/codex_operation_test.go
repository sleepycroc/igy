package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCodexPreToolChecksDecodedOperation(t *testing.T) {
	codexEnv(t)
	igy(t, "", "init")
	key := igy(t, codexKey, "add", "--type", "KEY")
	email := igy(t, "fake@example.invalid", "add", "--type", "EMAIL")
	escape := strings.NewReplacer("⟦", `\u27e6`, "⟧", `\u27e7`)
	escaped := escape.Replace(key)
	for _, tc := range []struct {
		name, tool, input, decision string
	}{
		{"literal", "WebFetch", `{"url":"` + key + `"}`, "deny"},
		{"escaped", "WebFetch", `{"url":"` + escaped + `"}`, "deny"},
		{"personal", "WebFetch", `{"url":"` + escape.Replace(email) + `"}`, "deny"},
		{"nested", "mcp__fetch", `{"args":[{"query":"` + escaped + `"}]}`, "deny"},
		{"member", "mcp__fetch", `{"args":[{"` + escaped + `":true}]}`, "deny"},
		{"embedded", "mcp__fetch", `{"args":"{\"q\":\"` + strings.ReplaceAll(escaped, `\`, `\\`) + `\"}"}`, "deny"},
		{"ordinary", "mcp__fetch", `{"args":[{"query":"hello"}]}`, ""},
		{"sibling", "Bash", `{"command":"echo ` + key + `","AuTh":"xxx"}`, "deny"},
		{"execution", "Bash", `{"command":"echo ` + escaped + `"}`, "allow"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := `{"hook_event_name":"PreToolUse","session_id":"s","tool_use_id":"` + tc.name +
				`","tool_name":"` + tc.tool + `","tool_input":` + tc.input + `}`
			wire := igy(t, raw, "hook", "codex", "PreToolUse")
			var reply struct {
				HookSpecificOutput struct {
					UpdatedInput       map[string]string
					PermissionDecision string
				}
			}
			require.NoError(t, json.Unmarshal([]byte(wire), &reply))
			got := reply.HookSpecificOutput
			require.Equal(t, tc.decision, got.PermissionDecision, wire)
			if tc.decision == "allow" {
				require.Equal(t, "echo "+codexKey, got.UpdatedInput["command"])
			} else {
				require.Nil(t, got.UpdatedInput)
				require.NotContains(t, wire, codexKey)
				require.NotContains(t, wire, "fake@example.invalid")
			}
		})
	}
}
