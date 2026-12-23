package proxy_test

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/proxy"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

func TestClaimedNumericAliases(t *testing.T) {
	for _, tc := range []struct {
		kind          token.Type
		first, digits string
	}{
		{token.KEY, `"82376149"`, "82376149"},
		{token.PHONE, "010-1234-5678", "821012345678"},
		{token.PHONE, "+1 (202) 555.0175", "12025550175"},
	} {
		t.Run(tc.first, func(t *testing.T) {
			f := setup(t)
			handle, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: tc.kind, Value: tc.first})
			require.NoError(t, err)
			x := exchange{
				path: anth, reply: `{}`,
				body: fmt.Sprintf(`{"model":"fake","max_tokens":64,"messages":[{"role":"user","content":"check test data"},{"role":"assistant","content":[{"type":"tool_use","name":"lookup","id":"tool1","input":{"code":%s}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"tool1","content":"not found"}]}]}`, tc.digits),
			}
			unclaimed, _ := f.post(x)
			require.Contains(t, unclaimed, `"code":`+tc.digits)

			_, err = f.v.Register(t.Context(), vault.Entry{Type: tc.kind, Value: tc.digits})
			require.ErrorIs(t, err, vault.ErrUnsafeAlias)
			// Automatic lookups may reuse the owner but must not add a
			// numeric reservation. Register the digits as their own PW.
			alias, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: tc.kind, Value: tc.digits})
			require.NoError(t, err)
			require.Equal(t, handle, alias)
			unchanged, _ := f.post(x)
			require.Equal(t, unclaimed, unchanged)
			handle, err = f.v.Register(t.Context(), vault.Entry{Type: token.PW, Value: tc.digits})
			require.NoError(t, err)
			require.NotEqual(t, alias, handle)
			sent, _ := f.post(x)
			require.NotContains(t, sent, tc.digits)
			require.Contains(t, sent, `"code":"`+handle+`"`)
			sent, _ = f.post(exchange{
				mode: proxy.MaskOnly, path: chat, reply: `{}`,
				body: fmt.Sprintf(`{"model":"fake","messages":[{"role":"assistant","tool_calls":[{"type":"function","id":"call1","function":{"name":"lookup","arguments":"{\"code\":%s}"}}]},{"role":"tool","tool_call_id":"call1","content":"done"}]}`, tc.digits),
			})
			require.NotContains(t, sent, tc.digits)
			require.Contains(t, sent, `{\"code\":\"`+handle+`\"}`)
		})
	}
}

func TestOpaqueSeparatorsAreLiteral(t *testing.T) {
	for _, kind := range []token.Type{token.PW, token.KEY, token.EMAIL, token.NAME} {
		for _, saved := range []string{"80-80", "80--80", "+80 (80)"} {
			t.Run(string(kind)+"/"+saved, func(t *testing.T) {
				f := setup(t)
				handle, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: kind, Value: saved})
				require.NoError(t, err)
				sent, _ := f.post(exchange{
					path: anth, reply: `{}`,
					body: fmt.Sprintf(`{"messages":[{"role":"assistant","content":[{"type":"tool_use","input":{"port":8080,"value":%q}}]}]}`, saved),
				})
				require.Contains(t, sent, `"port":8080`)
				require.Contains(t, sent, `"value":"`+handle+`"`)
				sent, _ = f.post(exchange{
					path: chat, reply: `{}`,
					body: `{"model":"fake","messages":[{"role":"assistant","tool_calls":[{"type":"function","id":"call1","function":{"name":"lookup","arguments":"{\"port\":8080}"}}]},{"role":"tool","tool_call_id":"call1","content":"done"}]}`,
				})
				require.Contains(t, sent, `\"port\":8080`)
			})
		}
	}
}
