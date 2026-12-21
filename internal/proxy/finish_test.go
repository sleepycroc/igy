package proxy_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/proxy"
)

func TestChatAbnormalFinishWithholdsPendingCalls(t *testing.T) {
	f := setup(t)
	fn := fmt.Sprintf(`{"name":"exec_command","arguments":%q}`, `{"cmd":"echo `+f.pw+`"}`)
	for _, reason := range []string{"length", "content_filter"} {
		for kind, fields := range map[string]string{
			"custom":   `"tool_calls":[{"index":0,"type":"custom","custom":{"name":"exec_command","input":"echo ` + f.pw + ` && "}}]`,
			"function": `"tool_calls":[{"index":0,"type":"function","function":` + fn + `}]`,
			"legacy":   `"function_call":` + fn,
		} {
			first := `{"choices":[{"index":0,"delta":{` + fields + `}}]}`
			var deltas []string
			if kind == "custom" {
				first = strings.Replace(first, ` && "`, `"`, 1)
				deltas = append(deltas, `{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"custom":{"input":" && "}}]}}]}`)
			}
			deltas = append(deltas, `{"choices":[{"index":0,"delta":{},"finish_reason":"`+reason+`"}]}`, `[DONE]`)
			for i, reply := range []string{
				`{"choices":[{"message":{` + fields + `},"finish_reason":"` + reason + `"}]}`,
				events(append([]string{first}, deltas...)...),
			} {
				t.Run(fmt.Sprintf("%s/%s/%d", kind, reason, i), func(t *testing.T) {
					x := exchange{path: chat, body: `{}`, reply: reply}
					_, got := f.post(x)
					for _, bad := range []string{fake, `"tool_calls"`, `"function_call"`, "[igy] restored:"} {
						require.NotContains(t, got, bad)
					}
					require.Contains(t, got, "[igy] blocked:")
					require.Contains(t, got, "Retry")
					require.Contains(t, got, `"finish_reason":"`+reason+`"`)
					x.mode = proxy.MaskOnly
					_, hook := f.post(x)
					require.Contains(t, hook, f.pw)
					require.NotContains(t, hook, fake)
				})
			}
		}
	}
}
