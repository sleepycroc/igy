package proxy_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/proxy"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

func events(data ...string) string { return "data: " + strings.Join(data, "\n\ndata: ") + "\n\n" }

func calls(name, a, b string) []exchange {
	first := `{"a":"` + a + `",`
	last := `"b":"` + b + `"}`
	return functionCalls(name, first, last)
}

func functionCalls(name, first, last string) []exchange {
	args := first + last
	fn := fmt.Sprintf(`"name":%q,"arguments":%q`, name, args)
	item := `{"type":"function_call","id":"fc_1","call_id":"c",` + fn + `}`
	output := `{"output":[` + item + `]}`
	return []exchange{
		{path: anth, reply: `{"content":[{"type":"tool_use","name":"` + name + `","input":` + args + `}],"stop_reason":"tool_use"}`},
		{path: chat, reply: `{"choices":[{"message":{"tool_calls":[{"function":{` + fn + `}}]},"finish_reason":"tool_calls"}]}`},
		{path: resp, reply: output},
		{path: anth, reply: events(
			`{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","name":"`+name+`","input":{}}}`,
			fmt.Sprintf(`{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":%q}}`, first),
			fmt.Sprintf(`{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":%q}}`, last),
			`{"type":"content_block_stop","index":0}`,
			`{"type":"message_delta","delta":{"stop_reason":"tool_use"}}`, `{"type":"message_stop"}`)},
		{path: chat, reply: events(
			fmt.Sprintf(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"name":%q,"arguments":%q}}]}}]}`, name, first),
			fmt.Sprintf(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":%q}}]}}]}`, last),
			`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`, `[DONE]`)},
		{path: resp, reply: events(
			`{"type":"response.output_item.added","output_index":0,"item":{"id":"fc_1","type":"function_call","name":"`+name+`","arguments":""}}`,
			fmt.Sprintf(`{"type":"response.function_call_arguments.delta","output_index":0,"delta":%q}`, first),
			fmt.Sprintf(`{"type":"response.function_call_arguments.delta","output_index":0,"delta":%q}`, last),
			`{"type":"response.output_item.done","output_index":0,"item":`+item+`}`,
			`{"type":"response.completed","response":`+output+`}`)},
	}
}

func TestCompleteArgumentObjectCheckedBeforeRelease(t *testing.T) {
	f := setup(t)
	for kind, last := range map[string]string{
		"key": `"mapping":{"` + f.pw + `":"val"}}`, "context": `"password":"changeme"}`,
		"padded": `"password":" changeme"}`, "nested": `"credentials":[{"api_key":"\t replace_me \n"}]}`,
	} {
		for i, x := range functionCalls("Slack", `{"a":"`+f.mail+`",`, last) {
			t.Run(fmt.Sprintf("%s/%d", kind, i), func(t *testing.T) {
				x.body = `{}`
				_, got := f.post(x)
				for _, bad := range []string{email, fake, "tool_use", "tool_calls", "function_call", "Slack", "[igy] restored:"} {
					require.NotContains(t, got, bad)
				}
				require.Contains(t, got, "[igy] blocked:")
				if kind == "padded" || kind == "nested" {
					require.Contains(t, got, "credential placeholder")
				}
				switch x.path {
				case anth:
					require.Contains(t, got, `"stop_reason":"end_turn"`)
				case chat:
					require.Contains(t, got, `"finish_reason":"stop"`)
				case resp:
					require.Contains(t, got, `"type":"output_text"`)
				}
			})
		}
	}
}

func TestDescriptionPaddingIsData(t *testing.T) {
	f := setup(t)
	x := functionCalls("Slack", `{"a":"`+f.mail+`",`, `"description":" changeme  "}`)[0]
	x.body = `{}`
	_, got := f.post(x)
	require.Contains(t, got, email)
	require.Contains(t, got, `"description":" changeme  "`)
}

func TestBlockedCallsNeverReachHarness(t *testing.T) {
	f := setup(t)
	for _, row := range []struct{ last, reason, guidance string }{
		{f.pw, "destination denied", "Remove keys"},
		{"YOUR_API_KEY", "credential placeholder", "registered credential"},
		{"xxx", "credential placeholder", "registered credential"},
		{"⟦KEY:openai_test_7f3aQ⟧", "unknown token", "registered token"},
		{"⟦PW:typo⟧", "incorrect token spelling", "token"},
	} {
		for i, x := range calls("Slack", f.mail, row.last) {
			t.Run(fmt.Sprintf("%s/%d", row.reason, i), func(t *testing.T) {
				x.body = `{}`
				_, got := f.post(x)
				for _, forbidden := range []string{fake, email, "tool_use", "tool_calls", "function_call", "Slack", "[igy] restored:"} {
					require.NotContains(t, got, forbidden)
				}
				require.Contains(t, got, "[igy] blocked: "+row.reason)
				require.Contains(t, got, row.guidance)
				switch x.path {
				case anth:
					require.Contains(t, got, `"stop_reason":"end_turn"`)
				case chat:
					require.Contains(t, got, `"finish_reason":"stop"`)
				case resp:
					require.Contains(t, got, `"type":"output_text"`)
				}
			})
		}
	}
}

func TestAllowedCallsRestoreOnlyAtOwningBoundary(t *testing.T) {
	f := setup(t)
	for _, x := range calls("exec_command", f.mail, f.pw) {
		x.body = `{}`
		_, got := f.post(x)
		require.Contains(t, got, fake)
		require.Contains(t, got, email)
		require.Contains(t, got, "[igy] restored:")
		x.mode = proxy.MaskOnly
		_, passthrough := f.post(x)
		require.Contains(t, passthrough, "exec_command")
		require.Contains(t, passthrough, f.pw)
		require.NotContains(t, passthrough, fake)
		require.NotContains(t, passthrough, email)
		require.NotContains(t, passthrough, "[igy] restored:")
	}
}

func TestAssistantTextKeepsSavedKey(t *testing.T) {
	f := setup(t)
	const value = "sk-proj-FAKEonlyGateIgy77777777777777"
	key, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.KEY, Value: value, Label: "openai gate"})
	require.NoError(t, err)
	body := `{"messages":[{"role":"user","content":"Repeat ` + key + `"}]}`
	text := "Your reference is " + key
	item := strings.Replace(answerItem, "DONE", text, 1)
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		for _, x := range []exchange{
			{path: anth, body: body, reply: `{"role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"` + text + `"}]}`},
			{path: chat, body: body, reply: `{"choices":[{"index":3,"message":{"role":"assistant","content":"` + text + `"},"finish_reason":"stop"}]}`},
			{path: resp, body: `{"input":"Repeat ` + key + `"}`, reply: `{"output":[` + item + `]}`},
		} {
			t.Run(string(mode)+x.path, func(t *testing.T) {
				x.mode = mode
				sent, got := f.post(x)
				require.Contains(t, sent, "Repeat "+key)
				require.NotContains(t, got, value)
				require.NotContains(t, got, "[igy] restored:")
				require.Equal(t, text, answerTexts(t, x.path, got)[1])
			})
		}
	}
}

func TestAssistantTextWithSplitHandle(t *testing.T) {
	f := setup(t)
	first, last := "before "+f.pw[:5], f.pw[5:]+" after"
	for path, template := range map[string]string{
		anth: `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":%q}}`,
		chat: `{"choices":[{"index":0,"delta":{"content":%q}}]}`,
		resp: `{"type":"response.output_text.delta","output_index":0,"delta":%q}`,
	} {
		sse := events(fmt.Sprintf(template, first), fmt.Sprintf(template, last))
		for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
			t.Run(string(mode)+path, func(t *testing.T) {
				_, got := f.post(exchange{path: path, mode: mode, body: `{}`, reply: sse})
				require.NotContains(t, got, fake)
				require.Contains(t, got, first)
				require.Contains(t, got, last)
			})
		}
	}
}

func TestAssistantTextEndsWithSplitHandleAndToolNotice(t *testing.T) {
	f := setup(t)
	fn := fmt.Sprintf(`{"name":"exec_command","arguments":%q}`, `{"cmd":"echo `+f.pw+`"}`)
	sse := events(
		`{"choices":[{"index":3,"delta":{"content":"See `+f.pw[:5]+`"}}]}`,
		`{"choices":[{"index":3,"delta":{"content":"`+f.pw[5:]+`","tool_calls":[{"index":0,"function":`+fn+`}]},"finish_reason":"tool_calls"}]}`,
		`[DONE]`)
	_, got := f.post(exchange{path: chat, body: `{}`, reply: sse})
	prose := strings.Join(streamTexts(t, chat, got), "")
	require.Contains(t, prose, "See "+f.pw+"\n[igy] restored: "+f.pw)
	require.NotContains(t, prose, fake)
	require.Contains(t, got, "echo "+fake)
}

func TestAssistantTextInResponsesSnapshots(t *testing.T) {
	f := setup(t)
	item := strings.Replace(answerItem, "DONE", f.pw, 1)
	sse := events(
		`{"type":"response.output_text.done","output_index":0,"text":"`+f.pw+`"}`,
		`{"type":"response.content_part.done","output_index":0,"part":{"type":"output_text","text":"`+f.pw+`"}}`,
		`{"type":"response.output_item.done","output_index":0,"item":`+item+`}`,
		`{"type":"response.completed","response":{"output":[`+item+`]}}`)
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		_, got := f.post(exchange{path: resp, mode: mode, body: `{}`, reply: sse})
		require.NotContains(t, got, fake)
		require.Equal(t, 4, strings.Count(got, `"text":"`+f.pw+`"`))
	}
}

func TestToolArgumentsRestoreSplitHandle(t *testing.T) {
	f := setup(t)
	for _, x := range functionCalls("exec_command", `{"cmd":"echo `+f.pw[:5], f.pw[5:]+`"}`)[3:] {
		x.body = `{}`
		_, got := f.post(x)
		require.Contains(t, got, "echo "+fake)
		require.Contains(t, got, "[igy] restored: "+f.pw)
	}
}

func TestFileToolUsesTargetPath(t *testing.T) {
	f := setup(t)
	for _, path := range []string{".env", "main.go"} {
		reply := `{"content":[{"type":"tool_use","name":"Write","input":{"file_path":"` + path + `","content":"` + f.pw + `"}}]}`
		_, got := f.post(exchange{path: anth, body: `{}`, reply: reply})
		if path == ".env" {
			require.Contains(t, got, fake)
		} else {
			require.NotContains(t, got, fake)
			require.Contains(t, got, "[igy] blocked:")
		}
	}
}

func TestIncompleteArgumentsCannotReleasePrefix(t *testing.T) {
	f := setup(t)
	x := exchange{path: resp, body: `{}`, reply: `{"output":[{"type":"function_call","name":"exec_command","arguments":"{\"cmd\":\"` + f.pw + `\""}]}`}
	_, got := f.post(x)
	require.NotContains(t, got, "function_call")
	require.NotContains(t, got, fake)
	require.Contains(t, got, "[igy] blocked:")
}
