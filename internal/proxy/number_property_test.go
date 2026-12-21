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
				spaces := []string{`\u0020`, `\u000a`, `\t`, `\r\n`}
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
