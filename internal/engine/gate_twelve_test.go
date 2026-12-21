package engine_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/exitcheck"
)

func TestTwelve(t *testing.T) {
	checkOccurrences(t, []occurrence{
		{"sig", `{"sig":"`, `"}`, true},
		{"sigEsc", `{"s\u0049g":"`, `"}`, true},
		{"sigSibling", `{"to":"`, `","X-SiG-V2":null}`, true},
		{"sigNested", `{"to":"`, `","data":"{\"s\\u0069g\":1}"}`, true},
		{"sigWord", "client --sig ", "", true},
		{"sigSpace", "sig = ", "", true},
		{"sigEq", "sig=", "", true},
		{"signature", `{"signature":"`, `"}`, true},
		{"mixed", `{"to":"`, `","extra":[{"myToKeN3":false}]}`, true},
		{"nested", `{"to":"`, `","data":"{\"p\\u0061ssword\":1}"}`, true},
		{"unicode", `{"co\u006fKIE":"`, `"}`, true},
		{"uri", "postgresql://demo:", "@db.invalid/demo", true},
		{"curl", "curl -u 'demo:", "' https://example.invalid/", true},
		{"curlUser", "curl --user 'demo:", "' https://example.invalid/", true},
		{"curlAttached", "curl -udemo:", " https://example.invalid/", true},
		{"curlEquals", "curl --user=demo:", " https://example.invalid/", true},
		{"curlArray", `["curl","-u","demo:`, `"]`, true},
		{"percent", "https://example.invalid/?p%61ssword=", "", true},
		{"percentSibling", `{"to":"`, `","route":"p%2561ssword=x"}`, true},
		{"mixedEscapes", `{"to":"`, `","route":"%5Cu0070%61ss=x"}`, true},
		{"roleSibling", `{"to":"`, `","url":"ssh://user:demo@host"}`, true},
		{"ordinaryUser", "curl --user ", " https://example.invalid/", false},
		{"ordinaryShort", "curl -u ", " https://example.invalid/", false},
		{"ordinaryPort", "https://db.invalid:5432/users?to=", "", false},
		{"ordinaryPath", "https://db.invalid/path:", "@path", false},
		{"base64", `{"blob":"cGFzc3dvcmQ=","to":"`, `"}`, false},
		{"base64Flag", `{"blob":"cGFzc3dvcmQ=","to":"`, `","OAuth2":false}`, true},
		{"ordinaryDir", "MODE=local mkdir -p ", "", false},
		{"ordinaryJSON", `{"to":"`, `","body":"hello"}`, false},
		{"ordinaryText", "send to ", "", false},
		{"ordinaryScript", "sh -c 'cp -p ", " backup'", false},
	})
}

func TestTwelveAtomic(t *testing.T) {
	for name, form := range map[string]string{
		"sig":       `{"sig":"xxx","to":"~"}`,
		"flag":      `client --sig xxx --user ~`,
		"signature": `client --signature xxx --user ~`,
		"escaped":   `{"s\u0069g":"x\u0078x","to":"~"}`,
		"percent":   `https://example.invalid/?p%61ssword=x%78x&to=~`,
		"userinfo":  `postgresql://demo:xxx@db.invalid/demo --to ~`,
		"curl":      `curl -u 'demo:xxx' --to ~`,
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			ctx := t.Context()
			h, err := f.e.Mask(ctx, "", engine.ToolOutput, "agent@example.invalid")
			require.NoError(t, err)
			input := strings.ReplaceAll(form, "~", h.Text)
			r, err := f.e.Restore(ctx, "", exitcheck.Command{}, input)
			require.NoError(t, err)
			require.Empty(t, r.Text)
			require.NotNil(t, r.Block)
			require.Equal(t, exitcheck.Placeholder, r.Block.Reason)
			require.Contains(t, []string{"xxx", `x\u0078x`, "x%78x"}, input[r.Block.Start:r.Block.End])
			list, err := f.v.List(ctx)
			require.NoError(t, err)
			require.True(t, list[0].LastAIOutput.IsZero())
		})
	}
}
