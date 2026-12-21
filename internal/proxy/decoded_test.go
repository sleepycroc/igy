package proxy_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/token"
)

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
