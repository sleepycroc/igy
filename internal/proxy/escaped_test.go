package proxy_test

import (
	"encoding/json"
	"fmt"
	"strconv"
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
					require.JSONEq(t, fmt.Sprintf(`{"text":%q}`, `folder:\`+h), sent)
					return
				}
				require.Equal(t, `folder:\`+h, forwarded(t, f, path, `folder:\`+spelling))
			})
		}
	}
}

// A match covers exactly the encoded value: an unescaped quote is a string
// delimiter, never value data, so valid embedded JSON stays valid.
func TestEscapedValueKeepsStringDelimiters(t *testing.T) {
	for _, path := range []string{anth, resp} {
		for value, cases := range map[string][2]string{
			`"Alpha-fake`: {`\u0041lpha-fake`, `\"Alpha-fake`},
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

func TestRepeatedEscapedRecordsWithLargeStore(t *testing.T) {
	const entries = 507
	f := setup(t)
	h := quotedPassword(t, f)
	for i := range entries - 1 {
		_, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: fmt.Sprintf("fake-entry-%03d-pass", i)})
		require.NoError(t, err)
	}
	record := fmt.Sprintf("INFO {\"stdout\":%q}\n", quoted)
	masked := fmt.Sprintf("INFO {\"stdout\":%q}\n", h)
	allocs := func(n int) float64 {
		return testing.AllocsPerRun(1, func() {
			require.Equal(t, strings.Repeat(masked, n), forwarded(t, f, resp, strings.Repeat(record, n)))
		})
	}
	// The engine's per-request store work is the same for one record and for
	// 3000; repeated records may add only a bounded scan, not store loads.
	// Counted in allocations, not time: loading the store allocates at least
	// once per field of every entry, so a load per record would cost far more
	// than ten allocations per entry for each extra record.
	one, many := allocs(1), allocs(3001)
	require.Less(t, (many-one)/3000, float64(10*entries))
}

// Name parts are separated by any space the raw detector accepts, whether
// it is escaped or literal next to another escape.
func TestEscapedNameWithUnicodeSpace(t *testing.T) {
	for _, space := range []string{"\u00a0", "\u2007", "\u202f", "\u3000"} {
		escaped := strings.TrimPrefix(strconv.QuoteToASCII(space), `"`)[:6]
		for kind, spelling := range map[string]string{
			"escaped": `Jane` + escaped + `Fakeperson`,
			"double":  `Jane\` + escaped + `Fakeperson`,
			"raw":     `Jane` + space + `Fakeperso\u006e`,
		} {
			for _, path := range []string{anth, chat, resp} {
				t.Run(escaped+kind+path, func(t *testing.T) {
					f := setup(t)
					h, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.NAME, Value: "Jane Fakeperson"})
					require.NoError(t, err)
					text := `INFO {"user":"` + spelling + `"} [ok]`
					body := fmt.Sprintf(`{"messages":[{"role":"user","content":%q}]}`, text)
					if path == resp {
						body = fmt.Sprintf(`{"input":%q}`, text)
					}
					sent, _ := f.post(exchange{path: path, body: body, reply: `{}`})
					require.NotContains(t, sent, "Fakeperso")
					require.Contains(t, sent, `INFO {\"user\":\"`+h+`\"} [ok]`)
				})
			}
		}
	}
}

// Clients send deeply nested tool schemas and tool output that was JSON
// encoded several times; neither may be refused or leak a saved value.
func TestDeeplyNestedJSONIsMasked(t *testing.T) {
	schema := fmt.Sprintf(`{"type":"string","description":%q}`, quoted)
	for i := range 40 {
		schema = fmt.Sprintf(`{"type":"object","properties":{"p%d":%s}}`, i, schema)
	}
	record := fmt.Sprintf(`{"stdout":%q}`, quoted)
	for range 8 {
		encoded, err := json.Marshal(record)
		require.NoError(t, err)
		record = string(encoded)
	}
	result := strings.Repeat("INFO "+record+"\n", 40)
	for path, body := range map[string]string{
		anth: `{"tools":[{"name":"t","input_schema":%s}],"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"t","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":%q}]}]}`,
		chat: `{"tools":[{"type":"function","function":{"name":"t","parameters":%s}}],"messages":[{"role":"assistant","tool_calls":[{"id":"c1","type":"function","function":{"name":"t","arguments":"{}"}}]},{"role":"tool","tool_call_id":"c1","content":%q}]}`,
		resp: `{"tools":[{"type":"function","name":"t","parameters":%s}],"input":[{"type":"function_call","call_id":"c1","name":"t","arguments":"{}"},{"type":"function_call_output","call_id":"c1","output":%q}]}`,
	} {
		t.Run(path, func(t *testing.T) {
			f := setup(t)
			h := quotedPassword(t, f)
			sent, _ := f.post(exchange{path: path, body: fmt.Sprintf(body, schema, result), reply: `{}`})
			require.NotContains(t, sent, "quoted-pass")
			require.GreaterOrEqual(t, strings.Count(sent, h), 41)
		})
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
