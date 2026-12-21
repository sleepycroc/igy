package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const fakeClaudeKey = "sk-ant-api03-FAKEigyFAKEigyFAKEigyFAKEigyFAKEigyFAKEigy-FAKE"

func claudeEnv(t *testing.T) {
	t.Helper()
	t.Setenv("IGY_HOME", t.TempDir())
	t.Setenv("IGY_MASTER_KEY", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32)))
	t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
}

func igy(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	root := NewRootCommand()
	root.SetArgs(args)
	root.SetIn(strings.NewReader(stdin))
	var out, diagnostic bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&diagnostic)
	require.NoError(t, root.ExecuteContext(t.Context()), diagnostic.String())
	return strings.TrimSuffix(out.String(), "\n")
}

// sample loads a payload recorded by the M2 probe (docs/design/hook-samples).
func sample(t *testing.T, event string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "design", "hook-samples", "claude", event+".json"))
	require.NoError(t, err)
	var p map[string]any
	require.NoError(t, json.Unmarshal(data, &p))
	return p
}

func setStdout(t *testing.T, p map[string]any, stdout string) {
	t.Helper()
	response, ok := p["tool_response"].(map[string]any)
	require.True(t, ok)
	response["stdout"] = stdout
}

type claudeReply struct {
	System   string `json:"systemMessage"`
	Specific struct {
		Input      map[string]any  `json:"updatedInput"`
		Event      string          `json:"hookEventName"`
		Decision   string          `json:"permissionDecision"`
		Reason     string          `json:"permissionDecisionReason"`
		Context    string          `json:"additionalContext"`
		ToolOutput json.RawMessage `json:"updatedToolOutput"`
	} `json:"hookSpecificOutput"`
}

func replay(t *testing.T, event string, p map[string]any) claudeReply {
	t.Helper()
	raw, err := json.Marshal(p)
	require.NoError(t, err)
	wire := igy(t, string(raw), "hook", "claude", event)
	var r claudeReply
	require.NoError(t, json.Unmarshal([]byte(wire), &r), wire)
	require.Equal(t, event, r.Specific.Event)
	return r
}

func TestClaudeSamplesRestoreForExecutionAndMaskResults(t *testing.T) {
	claudeEnv(t)
	igy(t, "", "init")
	handle := igy(t, fakeClaudeKey, "add", "--type", "KEY")

	prompt := replay(t, "UserPromptSubmit", sample(t, "UserPromptSubmit"))
	require.Nil(t, prompt.Specific.Input)
	require.Contains(t, prompt.Specific.Context, "igy tokens are live handles")
	require.Contains(t, prompt.System, "igy run")
	require.NotContains(t, prompt.Specific.Context+prompt.System, "010-0000-0000")

	pre := sample(t, "PreToolUse")
	pre["tool_input"] = map[string]any{"command": "printf %s " + handle + " > witness", "timeout": 5.0}
	before := replay(t, "PreToolUse", pre)
	require.Empty(t, before.Specific.Decision, "never auto-approve")
	require.Equal(t, map[string]any{"command": "printf %s " + fakeClaudeKey + " > witness", "timeout": 5.0},
		before.Specific.Input)
	require.NotContains(t, before.Specific.Context+before.System, fakeClaudeKey)

	post := sample(t, "PostToolUse")
	post["tool_input"] = pre["tool_input"]
	setStdout(t, post, "key="+fakeClaudeKey)
	after := replay(t, "PostToolUse", post)
	var result map[string]any
	require.NoError(t, json.Unmarshal(after.Specific.ToolOutput, &result))
	require.Equal(t, "key="+handle, result["stdout"])
	require.Equal(t, false, result["isImage"])
	for _, channel := range []string{after.Specific.Context, after.System} {
		require.Contains(t, channel, "[igy] restored: "+handle)
		require.NotContains(t, channel, fakeClaudeKey)
	}
}

func TestClaudePreToolDeniesWithoutRestoring(t *testing.T) {
	for name, tc := range map[string]struct {
		input  func(handle, dir string) map[string]any
		tool   string
		breaks bool
	}{
		"key into source": {tool: "Write", input: func(h, dir string) map[string]any {
			return map[string]any{"file_path": filepath.Join(dir, "main.go"), "content": "k := \"" + h + "\""}
		}},
		"unrestorable tool": {tool: "WebFetch", input: func(h, _ string) map[string]any {
			return map[string]any{"url": "https://example.invalid/?k=" + h}
		}},
		"vault unreadable": {tool: "Bash", breaks: true, input: func(h, _ string) map[string]any {
			return map[string]any{"command": "echo " + h}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			claudeEnv(t)
			igy(t, "", "init")
			handle := igy(t, fakeClaudeKey, "add", "--type", "KEY")
			if tc.breaks {
				vault := filepath.Join(os.Getenv("IGY_HOME"), "vault.db")
				require.NoError(t, os.Rename(vault, vault+".saved"))
				require.NoError(t, os.Mkdir(vault, 0o700))
			}
			p := sample(t, "PreToolUse")
			p["tool_name"], p["tool_input"] = tc.tool, tc.input(handle, t.TempDir())
			r := replay(t, "PreToolUse", p)
			require.Equal(t, "deny", r.Specific.Decision)
			require.Nil(t, r.Specific.Input)
			require.Contains(t, r.Specific.Reason, "[igy] blocked")
			require.NotContains(t, r.Specific.Reason+r.System, fakeClaudeKey)
		})
	}
}

func TestClaudeEditChecksCredentialContextOfTheWholeOperation(t *testing.T) {
	claudeEnv(t)
	igy(t, "", "init")
	const name = "FauxPersonExampleLongNameOnly"
	handle := igy(t, name, "add", "--type", "NAME")
	// A neutral path: t.TempDir() embeds the test name, which holds "cred".
	const src = "/nonexistent/igy-edit/src.go"
	edit := func(old, replacement string) claudeReply {
		p := sample(t, "PreToolUse")
		p["tool_name"] = "Edit"
		p["tool_input"] = map[string]any{"file_path": src, "old_string": old, "new_string": replacement}
		return replay(t, "PreToolUse", p)
	}
	for _, denied := range []claudeReply{
		edit(`password = "placeholder"`, `"`+handle+`"`),
		edit(`"placeholder"`, `secret = "`+handle+`"`),
	} {
		require.Equal(t, "deny", denied.Specific.Decision)
		require.Nil(t, denied.Specific.Input)
		require.NotContains(t, denied.Specific.Reason+denied.System, name)
	}
	allowed := edit(`greeting = "placeholder"`, `"`+handle+`"`)
	require.Empty(t, allowed.Specific.Decision, allowed.Specific.Reason)
	require.Equal(t, `greeting = "placeholder"`, allowed.Specific.Input["old_string"])
	require.Equal(t, `"`+name+`"`, allowed.Specific.Input["new_string"])
}

func TestClaudeUnsupportedToolDeniesEscapedTokens(t *testing.T) {
	claudeEnv(t)
	igy(t, "", "init")
	handle := igy(t, fakeClaudeKey, "add", "--type", "KEY")
	escaped := strings.NewReplacer("⟦", `\u27e6`, "⟧", `\u27e7`).Replace(handle)
	for _, input := range []string{
		`{"url":"https://example.invalid/` + escaped + `"}`,
		`{"args":{"nested":["` + escaped + `"]}}`,
		`{"arguments":"{\"q\":\"` + strings.ReplaceAll(escaped, `\`, `\\`) + `\"}"}`,
	} {
		raw := `{"hook_event_name":"PreToolUse","session_id":"s","tool_use_id":"u",` +
			`"tool_name":"mcp__fake__fetch","tool_input":` + input + `}`
		var r claudeReply
		require.NoError(t, json.Unmarshal([]byte(igy(t, raw, "hook", "claude", "PreToolUse")), &r))
		require.Equal(t, "deny", r.Specific.Decision, input)
		require.Nil(t, r.Specific.Input)
	}
}

func TestClaudePostToolWithholdsResultWhenMaskingFails(t *testing.T) {
	claudeEnv(t)
	igy(t, "", "init")
	vault := filepath.Join(os.Getenv("IGY_HOME"), "vault.db")
	require.NoError(t, os.Rename(vault, vault+".saved"))
	require.NoError(t, os.Mkdir(vault, 0o700))
	p := sample(t, "PostToolUse")
	setStdout(t, p, "key="+fakeClaudeKey)
	r := replay(t, "PostToolUse", p)
	require.NotContains(t, string(r.Specific.ToolOutput), fakeClaudeKey)
	require.Contains(t, string(r.Specific.ToolOutput), "[igy] blocked")
}
