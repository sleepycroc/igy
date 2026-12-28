package mcp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/mcp"
)

type reply struct {
	Error *struct {
		Message string `json:"message"`
		Code    int    `json:"code"`
	} `json:"error"`
	ID     json.RawMessage `json:"id"`
	Result json.RawMessage `json:"result"`
}

func serve(t *testing.T, s mcp.Server, input string) []reply {
	t.Helper()
	var out bytes.Buffer
	require.NoError(t, s.Serve(t.Context(), strings.NewReader(input), &out))
	var replies []reply
	for line := range strings.Lines(out.String()) {
		var r reply
		require.NoError(t, json.Unmarshal([]byte(line), &r))
		replies = append(replies, r)
	}
	return replies
}

var sample = mcp.Entry{
	Token: "⟦KEY:openai_test_7f3aQ⟧", Type: "KEY", Provider: "openai", Label: "openai test", State: "live",
	Created: "2026-12-01T09:00:00Z",
}

func fixed(context.Context) ([]mcp.Entry, error) { return []mcp.Entry{sample}, nil }

func TestInitializeNegotiatesVersionAndOffersOnlyListTokens(t *testing.T) {
	replies := serve(t, mcp.Server{List: fixed, Version: "v9"}, strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":"t","method":"tools/list"}`,
	}, "\n"))
	require.Len(t, replies, 3)
	var first, second struct {
		ProtocolVersion string                         `json:"protocolVersion"`
		Capabilities    map[string]json.RawMessage     `json:"capabilities"`
		ServerInfo      struct{ Name, Version string } `json:"serverInfo"`
	}
	require.NoError(t, json.Unmarshal(replies[0].Result, &first))
	require.NoError(t, json.Unmarshal(replies[1].Result, &second))
	require.Equal(t, "2025-03-26", first.ProtocolVersion)
	require.Equal(t, "2025-11-25", second.ProtocolVersion)
	require.Equal(t, []string{"tools"}, keys(first.Capabilities))
	require.Equal(t, "igy", first.ServerInfo.Name)
	require.Equal(t, "v9", first.ServerInfo.Version)

	require.JSONEq(t, `"t"`, string(replies[2].ID))
	var tools struct {
		Tools []struct {
			Annotations map[string]bool `json:"annotations"`
			Name        string          `json:"name"`
			InputSchema json.RawMessage `json:"inputSchema"`
		} `json:"tools"`
	}
	require.NoError(t, json.Unmarshal(replies[2].Result, &tools))
	require.Len(t, tools.Tools, 1)
	require.Equal(t, mcp.ToolName, tools.Tools[0].Name)
	require.JSONEq(t, `{"type":"object","properties":{},"additionalProperties":false}`,
		string(tools.Tools[0].InputSchema))
	require.True(t, tools.Tools[0].Annotations["readOnlyHint"])
	require.False(t, tools.Tools[0].Annotations["destructiveHint"])
}

func keys(m map[string]json.RawMessage) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestListTokensReturnsEntriesAndRejectsArguments(t *testing.T) {
	replies := serve(t, mcp.Server{List: fixed}, strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_tokens","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_tokens","arguments":{"token":"x"}}}`,
	}, "\n"))
	require.Len(t, replies, 2)
	var ok struct {
		Structured struct {
			Tokens []mcp.Entry `json:"tokens"`
		} `json:"structuredContent"`
		Content []struct{ Type, Text string } `json:"content"`
		IsError bool                          `json:"isError"`
	}
	require.NoError(t, json.Unmarshal(replies[0].Result, &ok))
	require.False(t, ok.IsError)
	require.Equal(t, []mcp.Entry{sample}, ok.Structured.Tokens)
	require.Len(t, ok.Content, 1)
	require.Equal(t, "text", ok.Content[0].Type)
	require.JSONEq(t, `{"tokens":[{"token":"⟦KEY:openai_test_7f3aQ⟧","type":"KEY","provider":"openai",
		"label":"openai test","state":"live","created":"2026-12-01T09:00:00Z"}]}`, ok.Content[0].Text)
	require.JSONEq(t, `{"content":[{"type":"text","text":"list_tokens takes no arguments"}],"isError":true}`,
		string(replies[1].Result))
}

func TestErrorsUseFixedCodesAndMessages(t *testing.T) {
	const probe = "PROBE-text-from-client"
	replies := serve(t, mcp.Server{List: fixed}, strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"` + probe + `"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"` + probe + `"}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":"` + probe + `"}`,
		`[]`,
		`{"jsonrpc":"2.0","id":5,"method":"` + probe,
		`{"id":6,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":null,"method":"ping"}`,
		`{"jsonrpc":"2.0","method":"` + probe + `"}`,
		`{"jsonrpc":"2.0","id":9,"method":"ping"}`,
	}, "\n"))
	codes := make([]int, len(replies))
	for i, r := range replies {
		if r.Error != nil {
			codes[i] = r.Error.Code
			require.NotContains(t, r.Error.Message, probe)
		}
	}
	require.Equal(t, []int{-32601, -32602, -32600, -32600, -32700, -32600, -32600, 0}, codes)
	require.JSONEq(t, `{}`, string(replies[7].Result))
}

func TestMemberNamesAreCaseSensitive(t *testing.T) {
	var out bytes.Buffer
	require.NoError(t, mcp.Server{List: fixed}.Serve(t.Context(), strings.NewReader(strings.Join([]string{
		`{"jsonrpc":"2.0","id":12,"method":"ping","ID":"PROBE-upper-id"}`,
		`{"jsonrpc":"2.0","method":"ping","ID":5}`,
		`{"jsonrpc":"2.0","id":13,"Method":"ping"}`,
		`{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"Name":"list_tokens"}}`,
		`{"jsonrpc":"2.0","id":15,"method":"initialize","params":{"ProtocolVersion":"2025-03-26"}}`,
	}, "\n")), &out))
	require.NotContains(t, out.String(), "PROBE")
	var ids []string
	var codes []int
	for line := range strings.Lines(out.String()) {
		var r reply
		require.NoError(t, json.Unmarshal([]byte(line), &r))
		ids = append(ids, string(r.ID))
		code := 0
		if r.Error != nil {
			code = r.Error.Code
		}
		codes = append(codes, code)
		if string(r.ID) == "15" {
			require.Contains(t, string(r.Result), `"protocolVersion":"2025-11-25"`)
		}
	}
	require.Equal(t, []string{"12", "13", "14", "15"}, ids)
	require.Equal(t, []int{0, -32600, -32602, 0}, codes)
}

func TestBatchGetsOneArrayReply(t *testing.T) {
	var out bytes.Buffer
	require.NoError(t, mcp.Server{List: fixed}.Serve(t.Context(), strings.NewReader(strings.Join([]string{
		`[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"},` +
			`{"jsonrpc":"2.0","id":2,"method":"PROBE-batch"},5,[]]`,
		`[{"jsonrpc":"2.0","method":"notifications/initialized"}]`,
		`[{"jsonrpc":"2.0","id":3,"method":"ping"}`,
	}, "\n")), &out))
	require.NotContains(t, out.String(), "PROBE")
	lines := slices.Collect(strings.Lines(out.String()))
	require.Len(t, lines, 2)
	var batch []reply
	require.NoError(t, json.Unmarshal([]byte(lines[0]), &batch))
	require.Len(t, batch, 4)
	require.JSONEq(t, `1`, string(batch[0].ID))
	require.JSONEq(t, `{}`, string(batch[0].Result))
	require.JSONEq(t, `2`, string(batch[1].ID))
	require.Equal(t, -32601, batch[1].Error.Code)
	require.Equal(t, -32600, batch[2].Error.Code)
	require.Equal(t, -32600, batch[3].Error.Code)
	var parse reply
	require.NoError(t, json.Unmarshal([]byte(lines[1]), &parse))
	require.Equal(t, -32700, parse.Error.Code)
}

func TestInvalidRequestObjectsGetErrorsNotSilence(t *testing.T) {
	replies := serve(t, mcp.Server{List: fixed}, strings.Join([]string{
		`{"foo":"boo"}`,
		`{"jsonrpc":"2.0","method":5}`,
		`{"method":"ping"}`,
		`{"jsonrpc":"2.0","id":8}`,
		`{"jsonrpc":"2.0","method":null}`,
		`{"jsonrpc":"2.0","id":9,"method":null}`,
		`{"jsonrpc":"2.0","id":10,"method":"ping","params":7}`,
		`{"jsonrpc":"2.0","id":11,"method":"ping","params":null}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized","params":"x"}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":12,"method":"ping","params":{}}`,
	}, "\n"))
	require.Len(t, replies, 10)
	require.JSONEq(t, `{}`, string(replies[9].Result))
	ids := make([]string, 9)
	for i, r := range replies[:9] {
		require.NotNil(t, r.Error)
		require.Equal(t, -32600, r.Error.Code)
		ids[i] = string(r.ID)
	}
	require.Equal(t, []string{"null", "null", "null", "8", "null", "9", "10", "11", "null"}, ids)

	var out bytes.Buffer
	require.NoError(t, mcp.Server{List: fixed}.Serve(t.Context(), strings.NewReader(
		`[{"foo":"boo"},{"jsonrpc":"2.0","method":null},{"jsonrpc":"2.0","id":5,"method":"ping","params":7}]`+"\n"), &out))
	require.JSONEq(t, `[{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"invalid request"}},`+
		`{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"invalid request"}},`+
		`{"jsonrpc":"2.0","id":5,"error":{"code":-32600,"message":"invalid request"}}]`, out.String())
}

func TestInvalidUTF8IsAParseErrorWithoutEcho(t *testing.T) {
	var out bytes.Buffer
	input := strings.Join([]string{
		"{\"jsonrpc\":\"2.0\",\"id\":\"PROBE-\xff\",\"method\":\"ping\"}",
		"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"PROBE-\xfe\"}",
		"[{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"},{\"jsonrpc\":\"2.0\",\"id\":\"\xc3\",\"method\":\"ping\"}]",
	}, "\n")
	require.NoError(t, mcp.Server{List: fixed}.Serve(t.Context(), strings.NewReader(input), &out))
	require.True(t, utf8.Valid(out.Bytes()))
	require.NotContains(t, out.String(), "PROBE")
	want := `{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error"}}`
	replies := serve(t, mcp.Server{List: fixed}, strings.Join([]string{
		`{"jsonrpc":"2.0","id":"a\ud800b","method":"ping"}`,
		`{"jsonrpc":"2.0","id":"a\ud800b","method":null}`,
	}, "\n"))
	require.Len(t, replies, 2)
	for _, r := range replies {
		require.Equal(t, "\"a\ufffdb\"", string(r.ID))
	}
	var batch bytes.Buffer
	require.NoError(t, mcp.Server{List: fixed}.Serve(t.Context(),
		strings.NewReader(`[{"jsonrpc":"2.0","id":"a\ud800b","method":null}]`+"\n"), &batch))
	require.NotContains(t, batch.String(), `\ud800`)
	require.Contains(t, batch.String(), "\"a\ufffdb\"")
	lines := slices.Collect(strings.Lines(out.String()))
	require.Len(t, lines, 3)
	for _, line := range lines {
		require.JSONEq(t, want, line)
	}
}

func TestListFailureLogsLocallyAndReturnsFixedToolError(t *testing.T) {
	var log bytes.Buffer
	failing := func(context.Context) ([]mcp.Entry, error) { return nil, errors.New("disk detail /private/path") }
	replies := serve(t, mcp.Server{List: failing, Log: &log},
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_tokens"}}`)
	require.Len(t, replies, 1)
	require.Contains(t, string(replies[0].Result), `"isError":true`)
	require.NotContains(t, string(replies[0].Result), "/private/path")
	require.Contains(t, log.String(), "disk detail /private/path")
}

func TestOversizedMessageStopsTheServer(t *testing.T) {
	var out bytes.Buffer
	err := mcp.Server{List: fixed}.Serve(t.Context(),
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"`+strings.Repeat("a", mcp.MaxMessage)+"\n"), &out)
	require.Error(t, err)
	require.JSONEq(t, `{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"message too large"}}`, out.String())
}

// The server is local-only by construction: its package cannot open a
// socket because nothing it links can.
func TestServerHasNoNetworkDependency(t *testing.T) {
	out, err := exec.CommandContext(t.Context(), "go", "list", "-deps", ".").Output()
	require.NoError(t, err)
	deps := strings.Fields(string(out))
	require.Contains(t, deps, "github.com/sleepycroc/igy/internal/mcp")
	for _, dep := range deps {
		require.False(t, dep == "net" || strings.HasPrefix(dep, "net/") || dep == "crypto/tls" || dep == "os/exec",
			"internal/mcp depends on %s", dep)
	}
}
