package proxy_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/proxy"
)

func TestMessagesMaxTokensWithholdsTrailingCall(t *testing.T) {
	f := setup(t)
	cmd := "echo " + f.pw + " && "
	complete := `{"type":"tool_use","id":"last","name":"Bash","input":{"command":"` + cmd + `"}}`
	for name, reply := range map[string]string{
		"json":                 `{"content":[` + complete + `],"stop_reason":"max_tokens"}`,
		"stream":               limitedStream(cmd, `"}`),
		"malformed stream":     limitedStream(cmd, ""),
		"malformed json input": `{"content":[{"type":"tool_use","id":"last","name":"Bash","input":"{"}],"stop_reason":"max_tokens"}`,
	} {
		t.Run(name, func(t *testing.T) {
			x := exchange{path: anth, body: `{}`, reply: reply}
			_, got := f.post(x)
			for _, bad := range []string{fake, "tool_use", "input_json_delta", "[igy] restored:"} {
				require.NotContains(t, got, bad)
			}
			require.Contains(t, got, "[igy] blocked:")
			require.Contains(t, got, "Retry")
			require.Contains(t, got, `"stop_reason":"max_tokens"`)
			x.mode = proxy.MaskOnly
			_, hook := f.post(x)
			require.Contains(t, hook, "tool_use")
			require.NotContains(t, hook, fake)
		})
	}
}

func limitedStream(cmd, end string) string {
	return events(
		`{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","name":"Bash","id":"last","input":{}}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"command\":\""}}`,
		fmt.Sprintf(`{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":%q}}`, cmd+end),
		`{"type":"content_block_stop","index":0}`,
		`{"type":"message_delta","delta":{"stop_reason":"max_tokens"}}`,
		`{"type":"message_stop"}`)
}

func TestEarlierMessagesCallSurvivesTruncatedTail(t *testing.T) {
	f := setup(t)
	first := `{"type":"tool_use","id":"first","name":"Bash","input":{"command":"echo ` + f.mail + `"}}`
	last := `{"type":"tool_use","id":"last","name":"Bash","input":{"command":"echo ` + f.pw + `"}}`
	for _, reply := range []string{
		`{"content":[` + first + `,` + last + `],"stop_reason":"max_tokens"}`,
		events(`{"type":"content_block_start","index":0,"content_block":`+first+`}`, `{"type":"content_block_stop","index":0}`) +
			strings.ReplaceAll(limitedStream("echo "+f.pw, `"}`), `"index":0`, `"index":1`),
	} {
		_, got := f.post(exchange{path: anth, body: `{}`, reply: reply})
		require.Contains(t, got, email)
		require.NotContains(t, got, fake)
		require.Equal(t, 1, strings.Count(got, `"type":"tool_use"`))
		require.Greater(t, strings.Index(got, "[igy] blocked:"), strings.Index(got, email))
	}
}

func TestMessagesRequireClosedBlockAndTerminalConfirmation(t *testing.T) {
	f := setup(t)
	normal := strings.Replace(limitedStream("echo "+f.pw, `"}`), "max_tokens", "tool_use", 1)
	ping := events(`{"type":"ping"}`)
	before, after, ok := strings.Cut(normal, events(`{"type":"content_block_stop","index":0}`))
	require.True(t, ok)
	_, unclosed := f.post(exchange{path: anth, body: `{}`, reply: before + after})
	require.NotContains(t, unclosed, fake)
	require.Contains(t, unclosed, "[igy] blocked:")
	_, closed := f.post(exchange{path: anth, body: `{}`, reply: strings.Replace(normal, after, ping+after, 1)})
	require.Contains(t, closed, "event: ping")
	require.Greater(t, strings.Index(closed, `"type":"tool_use"`), strings.Index(closed, "event: ping"))
	require.Contains(t, closed, fake)
}
