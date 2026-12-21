package proxy_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/proxy"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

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
