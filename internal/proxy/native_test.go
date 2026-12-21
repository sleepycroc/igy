package proxy_test

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func responsesPair(item, status string) []string {
	body := `{"status":"` + status + `","output":[` + item + `]}`
	add := `{"type":"response.output_item.added","output_index":0,"item":` + item + `}`
	done := `{"type":"response.output_item.done","output_index":0,"item":` + item + `}`
	end := `{"type":"response.` + status + `","response":` + body + `}`
	return []string{body, events(add, done, end)}
}

func TestIncompleteCallsWithheld(t *testing.T) {
	f := setup(t)
	item := `{"type":"function_call","status":"incomplete","id":"fc","name":"exec_command","arguments":"{\"cmd\":\"echo ` + f.pw + `\"}"}`
	custom := `{"type":"custom_tool_call","id":"ct","name":"exec_command","input":"echo ` + f.pw + ` && "}`
	unconfirmed := events(`{"type":"response.output_item.added","output_index":0,"item":`+custom+`}`,
		`{"type":"response.incomplete","response":{"status":"incomplete","output":[`+custom+`]}}`)
	for i, reply := range append(responsesPair(item, "incomplete"), unconfirmed) {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			_, got := f.post(exchange{path: resp, body: `{}`, reply: reply})
			require.NotContains(t, got, fake)
			require.NotContains(t, got, "function_call")
			require.NotContains(t, got, "custom_tool_call")
			require.Contains(t, got, "[igy] blocked:")
			require.Contains(t, got, `"type":"output_text"`)
		})
	}
}

func TestNativeCallsCheckedAtDestination(t *testing.T) {
	f := setup(t)
	for _, row := range []struct {
		kind, payload string
		allow         bool
	}{
		{"shell_call", `"action":{"commands":["printf ` + f.mail + `","printf YOUR_API_KEY"]}`, false},
		{"shell_call", `"action":{"commands":["printf ` + f.pw + `"]}`, true},
		{"apply_patch_call", `"operation":{"type":"create_file","path":"main.go","diff":"+ ` + f.mail + ` ` + f.pw + `"}`, false},
		{"apply_patch_call", `"operation":{"type":"update_file","path":".env","diff":"+ ` + f.pw + `"}`, true},
		{"other_call", `"input":"` + f.pw + `"`, false},
	} {
		item := `{"type":"` + row.kind + `","status":"completed","id":"one","call_id":"c",` + row.payload + `}`
		for i, reply := range responsesPair(item, "completed") {
			t.Run(fmt.Sprintf("%s/%t/%d", row.kind, row.allow, i), func(t *testing.T) {
				_, got := f.post(exchange{path: resp, body: `{}`, reply: reply})
				if !row.allow {
					require.NotContains(t, got, row.kind)
					require.NotContains(t, got, email)
					require.NotContains(t, got, fake)
					require.Contains(t, got, "[igy] blocked:")
					return
				}
				if i == 1 {
					_, data, found := strings.Cut(got, "event: response.completed\ndata: ")
					require.True(t, found)
					var snapshot struct{ Response json.RawMessage }
					require.NoError(t, json.Unmarshal([]byte(data), &snapshot))
					got = string(snapshot.Response)
				}
				var out struct{ Output []json.RawMessage }
				require.NoError(t, json.Unmarshal([]byte(got), &out))
				require.Len(t, out.Output, 2)
				require.Contains(t, string(out.Output[0]), "[igy] restored:")
				require.JSONEq(t, strings.ReplaceAll(item, f.pw, fake), string(out.Output[1]))
			})
		}
	}
}

func TestChatCustomExecution(t *testing.T) {
	f := setup(t)
	call := `{"id":"c","type":"custom","custom":{"name":"exec_command","input":"printf ` + f.pw + `"}}`
	for i, reply := range []string{
		`{"choices":[{"message":{"tool_calls":[` + call + `]},"finish_reason":"tool_calls"}]}`,
		events(`{"choices":[{"index":0,"delta":{"tool_calls":[`+call+`]}}]}`, `{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`, `[DONE]`),
	} {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			_, got := f.post(exchange{path: chat, body: `{}`, reply: reply})
			require.Contains(t, got, `"input":"printf `+fake+`"`)
			require.Contains(t, got, `"finish_reason":"tool_calls"`)
			require.NotContains(t, got, "[igy] blocked:")
		})
	}
}

func TestPatchDiffNeverEscapesBeforeApproval(t *testing.T) {
	f := setup(t)
	initial := `{"type":"apply_patch_call","id":"patch","operation":{"type":"update_file","path":"main.go","diff":""}}`
	item := strings.Replace(initial, `"diff":""`, `"diff":"+ `+f.pw+`"`, 1)
	reply := events(`{"type":"response.output_item.added","output_index":0,"item":`+initial+`}`,
		`{"type":"response.apply_patch_call_operation_diff.delta","output_index":0,"delta":"+ `+f.pw+`"}`,
		`{"type":"response.output_item.done","output_index":0,"item":`+item+`}`,
		`{"type":"response.completed","response":{"output":[`+item+`]}}`)
	_, got := f.post(exchange{path: resp, body: `{}`, reply: reply})
	require.NotContains(t, got, "apply_patch_call")
	require.NotContains(t, got, fake)
	require.Contains(t, got, "[igy] blocked: destination denied")
}

func TestCustomPatchChecksEachTarget(t *testing.T) {
	f := setup(t)
	for _, path := range []string{".env.local", "main.go"} {
		patch := `*** Begin Patch\n*** Add File: .env\n+KEY=` + f.pw + `\n*** Add File: ` + path + `\n+KEY=` + f.pw + `\n*** End Patch`
		reply := `{"output":[{"type":"custom_tool_call","name":"apply_patch","input":"` + patch + `"}]}`
		_, got := f.post(exchange{path: resp, body: `{}`, reply: reply})
		if path == ".env.local" {
			require.Contains(t, got, "KEY="+fake)
		} else {
			require.NotContains(t, got, fake)
			require.NotContains(t, got, "custom_tool_call")
			require.Contains(t, got, "[igy] blocked:")
		}
	}
}

func TestIncompleteResponsePreservesIndependentCompletion(t *testing.T) {
	f := setup(t)
	good := `{"type":"custom_tool_call","id":"good","status":"completed","name":"exec_command","input":"printf ` + f.pw + `"}`
	bad := `{"type":"custom_tool_call","id":"bad","status":"in_progress","name":"exec_command","input":"printf ` + f.mail + `"}`
	reply := `{"status":"incomplete","output":[` + good + `,` + bad + `]}`
	_, got := f.post(exchange{path: resp, body: `{}`, reply: reply})
	require.Contains(t, got, "printf "+fake)
	require.NotContains(t, got, email)
	require.Equal(t, 1, strings.Count(got, `"type":"custom_tool_call"`))
	require.Contains(t, got, "[igy] blocked:")
}
