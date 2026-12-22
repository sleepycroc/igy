package proxy_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/proxy"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

func TestSavedJSONNumbersMaskedUpstream(t *testing.T) {
	const card = "4111111111111111"
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		for _, tc := range []struct {
			name, path, body, field, control string
		}{
			{
				"review B1", anth,
				`{"model":"fake","max_tokens":64,"messages":[{"role":"user","content":"check test data"},{"role":"assistant","content":[{"type":"tool_use","name":"lookup","id":"tool1","input":{"card":4111111111111111}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"tool1","content":"not found"}]}]}`,
				`"card":"`, `"max_tokens":64`,
			},
			{
				"tool result", anth,
				`{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"c","content":[{"type":"text","text":"ok","values":[4111111111111111,9007199254740993]}]}]}]}`,
				`"values":["`, `,9007199254740993]`,
			},
			{
				"tool input and raw result", chat,
				`{"messages":[{"role":"assistant","tool_calls":[{"id":"c","function":{"name":"lookup","arguments":"{}"},"card":4111111111111111}]},{"role":"tool","tool_call_id":"c","content":"found 4111111111111111"}],"temperature":1.00e-1}`,
				`"card":"`, `"temperature":1.00e-1`,
			},
			{
				"structured output", resp,
				`{"input":[{"type":"shell_call_output","call_id":"c","output":[{"stdout":"ok","outcome":{"type":"exit","exit_code":0},"card":4111111111111111}]}]}`,
				`"card":"`, `"exit_code":0`,
			},
			{
				"extension", "/unknown",
				`{"payload":{"card":4111111111111111,"id":5555555555554444}}`,
				`"card":"`, `"id":5555555555554444`,
			},
		} {
			t.Run(string(mode)+"/"+tc.name, func(t *testing.T) {
				f := setup(t)
				handle, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.CARD, Value: card})
				require.NoError(t, err)

				sent, _ := f.post(exchange{path: tc.path, mode: mode, body: tc.body, reply: `{}`})
				require.NotContains(t, sent, card)
				require.Contains(t, sent, tc.field+handle+`"`)
				require.Contains(t, sent, tc.control)
			})
		}
	}
}

func TestSavedDigitsInsideNumber(t *testing.T) {
	f := setup(t)
	handle, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: "82376149"})
	require.NoError(t, err)

	sent, _ := f.post(exchange{
		path: resp, reply: `{}`,
		body: `{"input":[{"type":"shell_call","action":{"commands":["test","wait -82376149.00e+2 ms"],"timeout_ms":-82376149.00e+2,"code":82376149}}]}`,
	})
	require.Contains(t, sent, `"timeout_ms":-82376149.00e+2`)
	require.Contains(t, sent, `"code":"`+handle+`"`)
	require.Contains(t, sent, `"wait -`+handle+`.00e+2 ms"`)
}

func TestNumericSpellingPreservesPunctuation(t *testing.T) {
	for _, tc := range []struct {
		kind                token.Type
		saved, other, exact string
	}{
		{token.PW, "80.80", "8080", "80.80"},
		{token.PHONE, "+1 (202) 555.0175", "12025550175", "1202555.0175"},
		{token.CARD, "12,345", "12345", `"12,345"`},
	} {
		t.Run(tc.saved, func(t *testing.T) {
			f := setup(t)
			handle, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: tc.kind, Value: tc.saved})
			require.NoError(t, err)
			sent, _ := f.post(exchange{
				path: anth, reply: `{}`,
				body: `{"messages":[{"role":"assistant","content":[{"type":"tool_use","input":{"port":` + tc.other + `,"exact":` + tc.exact + `}}]}]}`,
			})
			require.Contains(t, sent, `"port":`+tc.other)
			require.Contains(t, sent, `"exact":"`+handle+`"`)
		})
	}
}

func TestSerializedPortDoesNotMatchDecimalPassword(t *testing.T) {
	f := setup(t)
	_, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: "80.80"})
	require.NoError(t, err)
	sent, _ := f.post(exchange{
		path: chat, reply: `{}`,
		body: `{"model":"fake","messages":[{"role":"assistant","tool_calls":[{"type":"function","id":"call1","function":{"name":"lookup","arguments":"{\"port\":8080,\"other\":[180.80,80.800,80.80e0]}"}}]},{"role":"tool","tool_call_id":"call1","content":"done"}]}`,
	})
	require.Contains(t, sent, `{\"port\":8080,\"other\":[180.80,80.800,80.80e0]}`)
}
