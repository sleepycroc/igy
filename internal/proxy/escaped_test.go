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

// Forwarded text before any appended notice, from user text or a tool result.
func forwarded(t *testing.T, f *fixture, path, text string) string {
	t.Helper()
	body := fmt.Sprintf(`{"messages":[{"role":"user","content":%q}]}`, text)
	if path == resp {
		body = fmt.Sprintf(`{"input":[{"type":"function_call_output","call_id":"c","output":%q}]}`, text)
	}
	sent, _ := f.post(exchange{path: path, body: body, reply: `{}`})
	var wire struct {
		Input    []struct{ Output string }
		Messages []struct{ Content string }
	}
	require.NoError(t, json.Unmarshal([]byte(sent), &wire))
	var got string
	if path == resp {
		require.NotEmpty(t, wire.Input)
		got = wire.Input[0].Output
	} else {
		require.NotEmpty(t, wire.Messages)
		got = wire.Messages[len(wire.Messages)-1].Content
	}
	before, _, _ := strings.Cut(got, "\n[igy]")
	return before
}

func TestEscapedValueAfterBackslash(t *testing.T) {
	for _, path := range []string{anth, resp, "/unknown"} {
		for _, spelling := range []string{`fake\"quoted-pass`, `fake\u0022quoted-pass`, `\u0066ake\"quoted-pass`} {
			t.Run(path+spelling, func(t *testing.T) {
				f := setup(t)
				h := quotedPassword(t, f)
				if path == "/unknown" {
					sent, _ := f.post(exchange{path: path, body: fmt.Sprintf(`{"text":%q}`, `folder:\`+spelling), reply: `{}`})
					require.JSONEq(t, fmt.Sprintf(`{"text":%q}`, "folder:"+h), sent)
					return
				}
				require.Equal(t, "folder:"+h, forwarded(t, f, path, `folder:\`+spelling))
			})
		}
	}
}

// A match covers exactly the encoded value: an unescaped quote is a string
// delimiter, never value data, so valid embedded JSON stays valid.
func TestEscapedValueKeepsStringDelimiters(t *testing.T) {
	for _, path := range []string{anth, resp} {
		for value, cases := range map[string][2]string{
			`"Alpha-fake`:  {`\u0041lpha-fake`, `\"Alpha-fake`},
			`fake-tail"`:  {`fake-tai\u006c`, `fake-tail\"`},
			`\fake-slash`: {`fake-slash`, `\\fake-slash`},
			`fake-back\`:  {`fake-bac\u006b`, `fake-back\\`},
		} {
			t.Run(path+value, func(t *testing.T) {
				f := setup(t)
				h, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: value})
				require.NoError(t, err)
				harmless := `INFO {"stdout":"` + cases[0] + `"} [ok]`
				require.Equal(t, harmless, forwarded(t, f, path, harmless))
				got := forwarded(t, f, path, `INFO {"stdout":"`+cases[1]+`"} [ok]`)
				require.Equal(t, `INFO {"stdout":"`+h+`"} [ok]`, got)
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
