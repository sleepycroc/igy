package proxy_test

import (
	"encoding/json"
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

func TestHostedSearchSequenceIsPreserved(t *testing.T) {
	const item = `{"type":"web_search_call","id":"ws_1","status":"completed","action":{"type":"search","query":"fake example"}}`
	const body = `{"status":"completed","output":[` + item + `]}`
	frames := []string{
		`{"type":"response.output_item.added","sequence_number":0,"output_index":0,"item":{"type":"web_search_call","id":"ws_1","status":"in_progress"}}`,
		`{"type":"response.web_search_call.in_progress","sequence_number":1,"output_index":0,"item_id":"ws_1"}`,
		`{"type":"response.web_search_call.searching","sequence_number":2,"output_index":0,"item_id":"ws_1"}`,
		`{"type":"response.web_search_call.completed","sequence_number":3,"output_index":0,"item_id":"ws_1"}`,
		`{"type":"response.output_item.done","sequence_number":4,"output_index":0,"item":` + item + `}`,
		`{"type":"response.completed","sequence_number":5,"response":` + body + `}`,
	}
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		for i, reply := range []string{body, events(frames...)} {
			t.Run(fmt.Sprintf("%s/%d", mode, i), func(t *testing.T) {
				f := setup(t)
				_, got := f.post(exchange{path: resp, mode: mode, body: `{}`, reply: reply})
				if i == 0 {
					require.JSONEq(t, body, got)
					return
				}
				var data []json.RawMessage
				for line := range strings.SplitSeq(got, "\n") {
					if raw, ok := strings.CutPrefix(line, "data: "); ok {
						data = append(data, json.RawMessage(raw))
					}
				}
				require.Len(t, data, len(frames))
				for j, want := range frames {
					require.JSONEq(t, want, string(data[j]))
				}
			})
		}
	}
}

func TestMaskOnlyForwardsPatchDeltas(t *testing.T) {
	f := setup(t)
	frames := []string{
		`{"type":"response.output_item.added","output_index":0,"item":{"id":"p","type":"apply_patch_call","operation":{"type":"update_file","path":"main.go","diff":""}}}`,
		`{"type":"response.apply_patch_call_operation_diff.delta","output_index":0,"delta":"+ "}`,
		`{"type":"response.apply_patch_call_operation_diff.delta","output_index":0,"delta":"` + f.pw + `"}`,
		`{"type":"response.output_item.done","output_index":0,"item":{"id":"p","type":"apply_patch_call","operation":{"type":"update_file","path":"main.go","diff":"+ ` + f.pw + `"}}}`,
	}
	_, got := f.post(exchange{mode: proxy.MaskOnly, path: resp, body: `{}`, reply: events(frames...)})
	var payloads []string
	for line := range strings.SplitSeq(got, "\n") {
		if raw, ok := strings.CutPrefix(line, "data: "); ok {
			payloads = append(payloads, raw)
		}
	}
	require.Len(t, payloads, len(frames))
	for i, want := range frames {
		require.JSONEq(t, want, payloads[i])
	}
}

func TestHostedItemsAreMaskedOnlyOnReplay(t *testing.T) {
	f := setup(t)
	for _, item := range []string{
		`{"type":"file_search_call","queries":["` + fake + `"]}`,
		`{"type":"code_interpreter_call","code":"` + fake + `"}`,
		`{"type":"image_generation_call","result":"` + fake + `"}`,
		`{"type":"mcp_call","arguments":"{\"a\":\"` + fake + `\"}"}`,
		`{"type":"shell_call","action":{"commands":["` + fake + `"]}}`,
	} {
		body := `{"tools":[{"type":"shell","environment":{"type":"container_auto"}}],"input":[` + item + `]}`
		reply := `{"output":[` + strings.ReplaceAll(item, fake, f.pw) + `]}`
		sent, got := f.post(exchange{path: resp, mode: proxy.Restore, body: body, reply: reply})
		require.Contains(t, sent, f.pw)
		items := snapshotItems(t, got)
		require.Len(t, items, 2)
		require.Contains(t, string(items[0]), "[igy] masked:")
		require.JSONEq(t, strings.ReplaceAll(item, fake, f.pw), string(items[1]))
	}
}
