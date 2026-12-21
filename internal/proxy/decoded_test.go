package proxy_test

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/proxy"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

func TestInlineClaimedNumberNeverForwarded(t *testing.T) {
	for _, space := range []string{`\u0020`, `\u2003`} {
		t.Run(space, func(t *testing.T) {
			f := setup(t)
			for _, value := range []string{`"82376149"`, "82376149"} {
				_, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.KEY, Value: value})
				require.NoError(t, err)
			}
			f.refused(exchange{
				mode: proxy.Restore, path: resp,
				body: fmt.Sprintf(`{"model":"fake","input":[{"type":"function_call","name":"lookup","call_id":"k","arguments":"{}"},{"type":"function_call_output","call_id":"k","output":%q}]}`, `log "[`+space+`82376149]"`),
			})
		})
	}
}

func TestInlineExponentRetainsEscapedSpelling(t *testing.T) {
	for _, space := range []string{`\u0020`, `\u2003`} {
		t.Run(space, func(t *testing.T) {
			f := setup(t)
			_, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: "82376149"})
			require.NoError(t, err)
			before, err := f.v.List(t.Context())
			require.NoError(t, err)
			text := `log "[` + space + `82376149.00e+2]"`
			require.Equal(t, text, forwarded(t, f, resp, text))
			after, err := f.v.List(t.Context())
			require.NoError(t, err)
			require.Equal(t, before, after)
		})
	}
}

func TestLogDiscovery(t *testing.T) {
	for _, tc := range []struct {
		text, secret string
		kind         token.Type
	}{
		{`[INFO] api_key=sk-proj-FAKEonlyGateIgy7777777777705`, "sk-proj-FAKEonlyGateIgy7777777777705", token.KEY},
		{`[INFO] contact case2row0@example.invalid`, "case2row0@example.invalid", token.EMAIL},
		{`C:\logs: contact windows@example.invalid`, "windows@example.invalid", token.EMAIL},
		{`{"stdout":"[INFO] contact hidden\u0040example.invalid"}`, "hidden@example.invalid", token.EMAIL},
		{`{"card":"5555555555554444"}`, "5555555555554444", token.CARD},
	} {
		t.Run(tc.secret, func(t *testing.T) {
			f := setup(t)
			got := forwarded(t, f, resp, tc.text)
			require.NotContains(t, got, tc.secret)
			spans := token.Scan(got)
			require.Len(t, spans, 1)
			require.NoError(t, spans[0].Err)
			require.Equal(t, tc.kind, spans[0].Token.Type())
			value, err := f.v.Resolve(t.Context(), token.Format(spans[0].Token))
			require.NoError(t, err)
			require.Equal(t, tc.secret, value.Value)
		})
	}
}
