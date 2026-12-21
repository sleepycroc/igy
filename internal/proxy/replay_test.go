package proxy_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/proxy"
)

func TestActualRestoredReplyReplayedOnceAtResult(t *testing.T) {
	for _, path := range []string{anth, chat, resp} {
		t.Run(path, func(t *testing.T) {
			f := setup(t)
			x := exchange{path: path, body: `{}`}
			switch path {
			case anth:
				x.reply = `{"role":"assistant","content":[{"type":"tool_use","id":"c","name":"Bash","input":{"command":"` + f.pw + `"}}]}`
			case chat:
				x.reply = `{"choices":[{"message":{"role":"assistant","tool_calls":[{"id":"c","function":{"name":"exec_command","arguments":"{\"cmd\":\"` + f.pw + `\"}"}}]}}]}`
			case resp:
				x.reply = `{"output":[{"type":"function_call","id":"fc_1","call_id":"c","name":"exec_command","arguments":"{\"cmd\":\"` + f.pw + `\"}"}]}`
			}
			_, reply := f.post(x)
			require.Contains(t, reply, fake)
			require.Contains(t, reply, "[igy] restored:")
			var wire struct {
				Choices []struct{ Message json.RawMessage }
				Output  []json.RawMessage
			}
			require.NoError(t, json.Unmarshal([]byte(reply), &wire))
			switch path {
			case anth:
				x.body = `{"messages":[` + reply + `,{"role":"user","content":[{"type":"tool_result","tool_use_id":"c","content":"done"}]}]}`
			case chat:
				x.body = `{"messages":[` + string(wire.Choices[0].Message) + `,{"role":"tool","tool_call_id":"c","content":"done"}]}`
			case resp:
				require.Len(t, wire.Output, 2)
				x.body = fmt.Sprintf(`{"input":[%s,%s,{"type":"function_call_output","call_id":"c","output":"done"}]}`, wire.Output[0], wire.Output[1])
			}
			sent, _ := f.post(x)
			for _, kind := range []string{"masked:", "token info:", "restored:"} {
				require.Equal(t, 1, strings.Count(sent, "[igy] "+kind), sent)
			}
			require.Greater(t, strings.Index(sent, "[igy] restored:"), strings.Index(sent, "done"))
			again, _ := f.post(x)
			require.Equal(t, sent, again)
		})
	}
}

func TestChatProseAndNoticesReplay(t *testing.T) {
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		t.Run(string(mode), func(t *testing.T) {
			f := setup(t)
			user := `{"role":"user","content":"` + fake + `"}`
			x := exchange{mode: mode, path: chat, body: `{"messages":[` + user + `]}`, reply: events(
				`{"choices":[{"index":0,"delta":{"content":"Hello"}}]}`,
				`{"choices":[{"index":0,"delta":{"content":" there"}}]}`,
				`{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`, `[DONE]`)}
			_, reply := f.post(x)
			var parts []string
			for line := range strings.SplitSeq(reply, "\n") {
				if data, ok := strings.CutPrefix(line, "data: "); ok && data != "[DONE]" {
					var chunk struct {
						Choices []struct{ Delta struct{ Content string } }
					}
					require.NoError(t, json.Unmarshal([]byte(data), &chunk))
					parts = append(parts, chunk.Choices[0].Delta.Content)
				}
			}
			prose := strings.Join(parts, "")
			require.True(t, strings.HasPrefix(prose, "[igy] masked:"), prose)
			require.True(t, strings.HasSuffix(prose, "\nHello there"), prose)
			x.body = fmt.Sprintf(`{"messages":[%s,{"role":"assistant","content":%q}]}`, user, prose)
			sent, _ := f.post(x)
			require.Contains(t, sent, `"content":"Hello there"`)
			require.Equal(t, 1, strings.Count(sent, "[igy] masked:"))
			require.Equal(t, 1, strings.Count(sent, "[igy] token info:"))
		})
	}
}
