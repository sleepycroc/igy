package exitcheck_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
)

func TestIndicatorSubstring(t *testing.T) {
	t.Parallel()
	for _, indicator := range []string{
		"comPASSion", "xPwD2", "nonSecretData", "myTokenCount", "monKey",
		"preAuthZ", "xBearerId", "credentials", "inCredible", "cookieJar",
		"sessionId", "privateData", "conCert", "mySignature2", "xsIg=value",
		`{"\u0070\u0077\u0064":false}`, `{"note":"mon\u004bey"}`,
		`{"note":"{\"field\":\"co\\u006fkie\"}"}`, `echo '{"field":"se\u0073sion"}'`,
		`{"a":[{"nested":"pr\u0069vate"}]}`, "# credential in comment",
	} {
		t.Run(indicator, func(t *testing.T) {
			email := handle(t, token.EMAIL, "")
			wire := token.Format(email)
			c := exitcheck.Checker{Resolver: vault{email: exitcheck.Value("agent@example.invalid")}}
			input := "MODE=test mkdir -p " + wire + "\n" + indicator
			got, b := c.Check(t.Context(), exitcheck.ExternalSend("mail"), input)
			require.Zero(t, got)
			require.NotNil(t, b)
			require.Equal(t, exitcheck.Denied, b.Reason)
			require.Equal(t, wire, input[b.Start:b.End])
			mixed := input + "\nxxx"
			got, b = c.Check(t.Context(), exitcheck.Command{}, mixed)
			require.Zero(t, got)
			require.NotNil(t, b)
			require.Equal(t, exitcheck.Placeholder, b.Reason)
			require.Equal(t, strings.LastIndex(mixed, "xxx"), b.Start)
		})
	}
}

func TestEncodedFiller(t *testing.T) {
	t.Parallel()
	email := handle(t, token.EMAIL, "")
	c := exitcheck.Checker{Resolver: vault{email: exitcheck.Value("agent@example.invalid")}}
	for _, raw := range []string{`x\u0078x`, `\u0063hangeme`, `x\\u0078x`} {
		t.Run(raw, func(t *testing.T) {
			input := `{"session":"` + raw + `","user":"` + token.Format(email) + `"}`
			got, b := c.Check(t.Context(), exitcheck.Command{}, input)
			require.Zero(t, got)
			require.NotNil(t, b)
			require.Equal(t, exitcheck.Placeholder, b.Reason)
			require.Equal(t, raw, input[b.Start:b.End])
		})
	}
}

func TestHandleMetadataRetainsCredentialPolicy(t *testing.T) {
	t.Parallel()
	for _, h := range []token.Token{
		handle(t, token.EMAIL, "session"),
		handle(t, token.KEY, ""),
		handle(t, token.PW, ""),
	} {
		wire := token.Format(h)
		c := exitcheck.Checker{Resolver: vault{h: exitcheck.Value("fake")}}
		input := "앞 " + wire + " xxx"
		got, b := c.Check(t.Context(), exitcheck.Command{}, input)
		require.Zero(t, got)
		require.NotNil(t, b)
		require.Equal(t, exitcheck.Placeholder, b.Reason)
		require.Equal(t, "xxx", input[b.Start:b.End])
	}
}
