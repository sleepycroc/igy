package proxy_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/proxy"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

func TestPastedJSONPreservesUnicodeWhitespace(t *testing.T) {
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		for _, path := range []string{anth, chat, resp, "/unknown"} {
			t.Run(string(mode)+path, func(t *testing.T) {
				f := setup(t)
				h := quotedPassword(t, f)
				for _, space := range []string{" ", "\u00a0"} {
					pasted := space + fmt.Sprintf(`{"stdout":%q}`, quoted) + space
					body := fmt.Sprintf(`{"messages":[{"role":"user","content":%q}]}`, pasted)
					if path == resp {
						body = fmt.Sprintf(`{"input":%q}`, pasted)
					}
					sent, _ := f.post(exchange{path: path, mode: mode, body: body, reply: `{}`})
					var wire struct {
						Input    string
						Messages []struct{ Content string }
					}
					require.NoError(t, json.Unmarshal([]byte(sent), &wire))
					got := wire.Input
					if path != resp {
						got = wire.Messages[len(wire.Messages)-1].Content
					}
					text, _, _ := strings.Cut(got, "\n[igy]")
					require.Equal(t, space+fmt.Sprintf(`{"stdout":%q}`, h)+space, text)
				}
			})
		}
	}
}

func TestEscapedRegistrationOutsideJSON(t *testing.T) {
	f := setup(t)
	h, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: "fake\"\\/\n\t<&>é🚀"})
	require.NoError(t, err)
	for name, spelling := range map[string]string{
		"html":    `fake\"\\/\n\t\u003c\u0026\u003eé🚀`,
		"literal": `fake\"\\/\n\t<&>é🚀`,
		"slash":   `fake\"\\\/\n\t<&>é🚀`,
		"unicode": `\u0066ake\u0022\u005C\u002f\u000a\u0009\u003C\u0026\u003E\u00E9\uD83D\uDE80`,
	} {
		t.Run(name, func(t *testing.T) {
			const prefix = `log \t [INFO] `
			body := fmt.Sprintf(`{"text":%q}`, prefix+spelling+" [ok]")
			sent, _ := f.post(exchange{path: "/unknown", body: body, reply: `{}`})
			var wire struct{ Text string }
			require.NoError(t, json.Unmarshal([]byte(sent), &wire))
			require.Equal(t, prefix+h+" [ok]", wire.Text)
		})
	}
}
