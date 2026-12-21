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

func omoEnv(t *testing.T) {
	t.Helper()
	t.Setenv("IGY_HOME", t.TempDir())
	t.Setenv("IGY_MASTER_KEY", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32)))
	t.Setenv("OMO_CODING_AGENT_DIR", t.TempDir())
}

func omoSample(t *testing.T, event string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "design", "hook-samples", "omo", event+".json"))
	require.NoError(t, err)
	return string(data)
}

func TestOmoTransformsInputBeforeStorageAndScopesNoticesToSession(t *testing.T) {
	omoEnv(t)
	igy(t, "", "init")
	input := omoSample(t, "input")
	var reply struct{ Action, Text, Context string }
	wire := igy(t, input, "hook", "omo", "input")
	require.NoError(t, json.Unmarshal([]byte(wire), &reply))
	require.Equal(t, "transform", reply.Action)
	require.True(t, strings.HasPrefix(reply.Text, "probe  ⟦PHONE:"))
	require.NotContains(t, wire, "010-0000-0000")
	require.Contains(t, reply.Context, "[igy] masked:")
	repeat := igy(t, input, "hook", "omo", "input")
	require.NotContains(t, repeat, "[igy] masked:")

	start := omoSample(t, "before_agent_start")
	require.JSONEq(t, `{"context":""}`, igy(t, start, "hook", "omo", "before_agent_start"))
	headers := omoSample(t, "before_provider_headers")
	require.JSONEq(t, `{"x-igy-session":"01a296bd-8b36-720f-bbfa-3924610ce66b"}`,
		igy(t, headers, "hook", "omo", "before_provider_headers"))
}

func TestOmoRestoresOnlyBashAndNotifiesOnMatchingMaskedResult(t *testing.T) {
	omoEnv(t)
	igy(t, "", "init")
	handle := igy(t, fakeClaudeKey, "add", "--type", "KEY")
	call := strings.ReplaceAll(omoSample(t, "tool_call"), "TOKEN", handle)
	require.JSONEq(t, `{"block":false,"command":"printf `+fakeClaudeKey+` > witness; cat fixture"}`,
		igy(t, call, "hook", "omo", "tool_call"))
	result := strings.ReplaceAll(omoSample(t, "tool_result"), "RAW_RESULT", fakeClaudeKey)
	other := strings.ReplaceAll(result, "toolu_probe", "other")
	require.NotContains(t, igy(t, other, "hook", "omo", "tool_result"), "[igy] restored:")
	wire := igy(t, result, "hook", "omo", "tool_result")
	require.NotContains(t, wire, fakeClaudeKey)
	var reply struct {
		User    string
		Content []struct{ Type, Text string }
	}
	require.NoError(t, json.Unmarshal([]byte(wire), &reply))
	require.Len(t, reply.Content, 2)
	require.Equal(t, handle, reply.Content[0].Text)
	require.Equal(t, "text", reply.Content[1].Type)
	require.Contains(t, reply.Content[1].Text, "[igy] restored: "+handle)
	require.Contains(t, reply.User, "[igy] restored: "+handle)
	require.NotContains(t, igy(t, result, "hook", "omo", "tool_result"), "[igy] restored:")
}

func TestOmoBlocksUnknownToolsWithTokensAndWithholdsOnError(t *testing.T) {
	omoEnv(t)
	igy(t, "", "init")
	handle := igy(t, fakeClaudeKey, "add", "--type", "KEY")
	call := strings.ReplaceAll(omoSample(t, "tool_call"), "TOKEN", handle)
	for _, raw := range []string{strings.ReplaceAll(call, `"bash"`, `"send"`), `{`, omoSample(t, "tool_result")} {
		wire := igy(t, raw, "hook", "omo", "tool_call")
		var reply struct {
			Reason string
			Block  bool
		}
		require.NoError(t, json.Unmarshal([]byte(wire), &reply))
		require.True(t, reply.Block)
		require.Contains(t, reply.Reason, "[igy] blocked")
		require.NotContains(t, wire, fakeClaudeKey)
	}
	t.Setenv("IGY_HOME", t.TempDir())
	require.Contains(t, igy(t, call, "hook", "omo", "tool_call"), `"block":true`)
	require.Contains(t, igy(t, omoSample(t, "input"), "hook", "omo", "input"), `"action":"handled"`)
	result := igy(t, omoSample(t, "tool_result"), "hook", "omo", "tool_result")
	require.NotContains(t, result, "RAW_RESULT")
	require.Contains(t, result, `"isError":true`)
}

func TestOmoUnsupportedToolDeniesEveryTokenSpelling(t *testing.T) {
	omoEnv(t)
	igy(t, "", "init")
	handle := igy(t, fakeClaudeKey, "add", "--type", "KEY")
	escaped := strings.NewReplacer("⟦", `\u27e6`, "⟧", `\u27e7`).Replace(handle)
	embedded := strings.ReplaceAll(escaped, `\`, `\\`)
	type decision struct {
		Command *string
		Reason  string
		Block   bool
	}
	send := func(input string) (reply decision) {
		raw := `{"sessionId":"s","event":{"type":"tool_call","toolName":"write","toolCallId":"c","input":` + input + `}}`
		wire := igy(t, raw, "hook", "omo", "tool_call")
		require.NotContains(t, wire, fakeClaudeKey)
		require.NoError(t, json.Unmarshal([]byte(wire), &reply))
		return reply
	}
	for _, input := range []string{
		`{"path":"plain.json","content":"` + handle + `"}`,
		`{"path":"escaped.json","content":"` + escaped + `"}`,
		`{"path":"escaped.json","content":"{\"value\":\"` + embedded + `\"}"}`,
		`{"args":{"nested":["` + escaped + `"]}}`,
		`{"args":{"` + escaped + `":true}}`,
	} {
		reply := send(input)
		require.True(t, reply.Block, input)
		require.Nil(t, reply.Command, input)
		require.Contains(t, reply.Reason, "[igy] blocked", input)
	}
	require.False(t, send(`{"path":"plain.json","content":"{\"value\":\"\\u0041pple\"}"}`).Block)
}
