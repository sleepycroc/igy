package proxy_test

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/proxy"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

func TestSerializedNumberLiteralsDoNotCreateEntries(t *testing.T) {
	for _, literal := range []string{"1701011000000.0", "-5555555555554444", "1.1701011000000e-3", "1E+12025550175"} {
		for path, body := range map[string]string{
			anth: `{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"c","content":%q}]}]}`,
			chat: `{"messages":[{"role":"assistant","tool_calls":[{"id":"c","type":"function","function":{"name":"lookup","arguments":%q}}]}]}`,
			resp: `{"input":[{"type":"function_call_output","call_id":"c","output":%q}]}`,
		} {
			t.Run(literal+path, func(t *testing.T) {
				f := setup(t)
				before, err := f.v.List(t.Context())
				require.NoError(t, err)
				doc := `{"timestamp_ms":` + literal + `}`
				sent, _ := f.post(exchange{path: path, body: fmt.Sprintf(body, doc), reply: `{}`})
				require.Contains(t, sent, `\"timestamp_ms\":`+literal+`}`)
				after, err := f.v.List(t.Context())
				require.NoError(t, err)
				require.Equal(t, before, after)
			})
		}
	}
}

func TestNumbersInNestedSerializedResults(t *testing.T) {
	for _, record := range []string{`{"item:12":-5555555555554444}`, "{\"id\":\n1701011000000.0\n}"} {
		t.Run(record, func(t *testing.T) {
			f := setup(t)
			before, err := f.v.List(t.Context())
			require.NoError(t, err)
			wrapper := fmt.Sprintf(`{"stdout":%q}`, record)
			sent, _ := f.post(exchange{
				path: resp, reply: `{}`,
				body: fmt.Sprintf(`{"input":[{"type":"function_call_output","call_id":"c","output":%q}]}`, wrapper),
			})
			require.Equal(t, wrapper, resultText(t, resp, sent))
			after, err := f.v.List(t.Context())
			require.NoError(t, err)
			require.Equal(t, before, after)
		})
	}
}

func TestEscapedNumberDoesNotChangeReplay(t *testing.T) {
	for _, suffix := range []string{`\u0020}`, `\u007d`, `\n}`} {
		t.Run(suffix, func(t *testing.T) {
			f := setup(t)
			_, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.CARD, Value: "4111111111111111"})
			require.NoError(t, err)
			before, err := f.v.List(t.Context())
			require.NoError(t, err)
			native := exchange{
				path: anth, reply: `{}`,
				body: `{"model":"fake","max_tokens":64,"messages":[{"role":"user","content":"check test data"},{"role":"assistant","content":[{"type":"tool_use","name":"lookup","id":"tool1","input":{"code":1701011000000}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"tool1","content":"not found"}]}]}`,
			}
			first, _ := f.post(native)
			wrapper := `{"stdout":"{\"id\":1701011000000.0` + suffix + `"}`
			sent, _ := f.post(exchange{
				path: anth, reply: `{}`,
				body: fmt.Sprintf(`{"model":"fake","max_tokens":64,"messages":[{"role":"user","content":"check test data"},{"role":"assistant","content":[{"type":"tool_use","name":"lookup","id":"tool1","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"tool1","content":%q}]}]}`, wrapper),
			})
			again, _ := f.post(native)
			require.Equal(t, first, again)
			require.Contains(t, sent, "1701011000000.0")
			after, err := f.v.List(t.Context())
			require.NoError(t, err)
			require.Equal(t, before, after)
		})
	}
}

func TestSerializedNumericResultKeepsUnregisteredIDs(t *testing.T) {
	f := setup(t)
	sent, _ := f.post(exchange{
		path: resp, reply: `{}`,
		body: `{"input":[{"type":"function_call_output","call_id":"k","output":"{\"values\":[1701011000000,5555555555554444]}"}]}`,
	})
	require.Contains(t, sent, `[1701011000000,5555555555554444]`)
}

func TestSerializedTimestampStaysNumeric(t *testing.T) {
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		t.Run(string(mode), func(t *testing.T) {
			f := setup(t)
			_, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.CARD, Value: "4111111111111111"})
			require.NoError(t, err)
			before, err := f.v.List(t.Context())
			require.NoError(t, err)
			plain := exchange{
				mode: mode, path: anth, reply: `{}`,
				body: `{"messages":[{"role":"assistant","content":[{"type":"tool_use","input":{"timestamp_ms":1701011000000}}]}]}`,
			}
			first, _ := f.post(plain)
			require.Contains(t, first, `"timestamp_ms":1701011000000`)
			sent, _ := f.post(exchange{
				mode: mode, path: chat, reply: `{}`,
				body: `{"model":"fake","messages":[{"role":"assistant","tool_calls":[{"type":"function","id":"call1","function":{"name":"lookup","arguments":"{\"timestamp_ms\":1701011000000}"}}]},{"role":"tool","tool_call_id":"call1","content":"done"}]}`,
			})
			require.Contains(t, sent, `\"timestamp_ms\":1701011000000`)
			again, _ := f.post(plain)
			require.Equal(t, first, again)
			after, err := f.v.List(t.Context())
			require.NoError(t, err)
			require.Equal(t, before, after)

			handle, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: "1701011000000"})
			require.NoError(t, err)
			saved, _ := f.post(plain)
			require.NotContains(t, saved, "1701011000000")
			require.Contains(t, saved, `"timestamp_ms":"`+handle+`"`)
		})
	}
}
