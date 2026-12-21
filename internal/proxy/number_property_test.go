package proxy_test

import (
	"fmt"
	"math/rand/v2"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/proxy"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

// Exercise both the native walk and the raw/decoded boundary. The same
// digits inside a different numeric literal are an unrelated control.
func TestNumericHistoryProperty(t *testing.T) {
	rng := rand.New(rand.NewPCG(49, 52))
	for _, kind := range []token.Type{token.KEY, token.PW, token.PHONE, token.EMAIL, token.RRN, token.CARD, token.NAME} {
		for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
			for _, path := range []string{anth, chat, resp} {
				digits := strconv.Itoa(10000000 + rng.IntN(90000000))
				control := fmt.Sprintf("%d.00e-%d", 1701011000000+rng.IntN(99999), 1+rng.IntN(9))
				spaces := []string{`\u0020`, `\u2003`, `\u000a`, `\t`, `\r\n`, `\r`, `\n`}
				space := spaces[rng.IntN(len(spaces))]
				t.Run(string(kind)+"/"+string(mode)+path, func(t *testing.T) {
					f := setup(t)
					handle, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: kind, Value: digits})
					require.NoError(t, err)
					before, err := f.v.List(t.Context())
					require.NoError(t, err)
					distinct := digits + ".00e+2"
					wrap := func(value string) string {
						return `{"stdout":"{\"a\":[` + space + value + space + `,` + control + space + `,9007199254740993,` + distinct + space + `]}"}`
					}
					request := func(doc string) exchange {
						data := fmt.Sprintf(`{"pairs":[{"bare":%s,"quoted":%q}],"id":9007199254740993,"doc":%q}`, digits, digits, doc)
						var body string
						switch path {
						case anth:
							body = `{"messages":[{"role":"assistant","content":[{"type":"tool_use","input":` + data + `}]}]}`
						case chat:
							body = `{"messages":[{"role":"tool","content":"ok","meta":` + data + `}]}`
						case resp:
							body = `{"input":[{"type":"function_call_output","output":"ok","meta":` + data + `}]}`
						}
						return exchange{mode: mode, path: path, body: body, reply: `{}`}
					}

					// Escaped string digits must be masked even after multiple decoding steps.
					escaped := fmt.Sprintf(`\"\\u%04x%s\"`, digits[0], digits[1:])
					sent, _ := f.post(request(wrap(escaped)))
					require.Equal(t, 1, strings.Count(sent, distinct))
					require.NotContains(t, strings.ReplaceAll(sent, distinct, ""), digits)
					require.Contains(t, sent, `"bare":"`+handle+`"`)
					require.Contains(t, sent, `"quoted":"`+handle+`"`)
					require.Contains(t, sent, `\\\"`+handle+`\\\"`)
					require.Contains(t, sent, control)
					require.Equal(t, 2, strings.Count(sent, "9007199254740993"))

					f.refused(request(wrap(digits)))
					after, err := f.v.List(t.Context())
					require.NoError(t, err)
					require.Equal(t, before, after)
				})
			}
		}
	}
}

func TestDecodedHistoryProperty(t *testing.T) {
	rng := rand.New(rand.NewPCG(52, 49))
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		for _, route := range []struct{ path, body string }{
			{anth, `{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"c","content":%q}]}]}`},
			{chat, `{"messages":[{"role":"tool","tool_call_id":"c","content":%q}]}`},
			{resp, `{"input":[{"type":"function_call_output","call_id":"c","output":%q}]}`},
		} {
			for _, gap := range []string{`\u2003`, `\u0020`, `\t`, `\n`, `\r`, `\u000d\u000a`} {
				id := strconv.Itoa(10000000 + rng.IntN(90000000))
				key := "sk-proj-FAKEonlyGateIgy777777" + strconv.Itoa(rng.IntN(90000)+10000)
				mail := fmt.Sprintf("log%d@example.invalid", rng.IntN(100000))
				t.Run(string(mode)+route.path+"/"+gap, func(t *testing.T) {
					f := setup(t)
					for _, value := range []string{`"` + id + `"`, id} {
						_, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.KEY, Value: value})
						require.NoError(t, err)
					}
					number := id + ".00e+2"
					prefix := `[INFO] "\uD83D\uDE80\/\u005b` + gap + number + gap + `\u005d\u003a` + gap
					join := `\u002c` + gap
					suffix := `\r\n\/\uD83D\uDE80"`
					text := prefix + strings.Replace(key, "-", `\u002d`, 1) + join + strings.Replace(mail, "@", `\u0040`, 1) + suffix
					post := func(text string) exchange {
						return exchange{mode: mode, path: route.path, body: fmt.Sprintf(route.body, text), reply: `{}`}
					}
					sent, _ := f.post(post(text))
					got, _, _ := strings.Cut(resultText(t, route.path, sent), "\n[igy]")
					spans := token.Scan(got)
					require.Len(t, spans, 2)
					for i, want := range []string{key, mail} {
						require.NoError(t, spans[i].Err)
						value, err := f.v.Resolve(t.Context(), token.Format(spans[i].Token))
						require.NoError(t, err)
						require.Equal(t, want, value.Value)
					}
					require.Equal(t, prefix+token.Format(spans[0].Token)+join+token.Format(spans[1].Token)+suffix, got)
					f.refused(post(`log "\u005b` + gap + id + gap + `\u005d"`))
					entries, err := f.v.List(t.Context())
					require.NoError(t, err)
					require.Len(t, entries, 5) // Two fixture values, the saved key and two discoveries.
				})
			}
		}
	}
}

func TestDiscoveryUsesDecodedStrings(t *testing.T) {
	f := setup(t)
	for _, text := range []string{
		`{"stdout":"new\u0040example.invalid"}`,
		`run "check" for another@example.invalid`,
		`prefix@example.invalid {"code":1701011000000.0} suffix@example.invalid`,
	} {
		sent, _ := f.post(exchange{
			path: resp, reply: `{}`,
			body: fmt.Sprintf(`{"input":[{"type":"function_call_output","output":%q}]}`, text),
		})
		require.NotContains(t, sent, "example.invalid")
		require.Contains(t, sent, "⟦EMAIL:")
	}
}
