package proxy_test

import (
	"encoding/json"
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

// Exercise the native walk and serialized documents, nested once more in a
// string member. Only complete saved numbers become quoted handles; string
// members with brackets, braces, percent and escape spellings, unrelated
// numbers and the document's whitespace stay byte-identical.
func TestNumericHistoryProperty(t *testing.T) {
	rng := rand.New(rand.NewPCG(49, 52))
	fillers := []string{`"x[]y"`, `"{}"`, `"%25%5B"`, `"a\"b"`, `"\u005b\\"`, `"\uD83D\uDE80"`}
	spaces := []string{" ", "\t", "\n", "\r\n", "\r", ""}
	for _, kind := range []token.Type{token.KEY, token.PW, token.PHONE, token.EMAIL, token.RRN, token.CARD, token.NAME} {
		for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
			for _, path := range []string{anth, chat, resp} {
				digits := strconv.Itoa(10000000 + rng.IntN(90000000))
				control := fmt.Sprintf("%d.00e-%d", 1701011000000+rng.IntN(99999), 1+rng.IntN(9))
				space := spaces[rng.IntN(len(spaces))]
				filler := fillers[rng.IntN(len(fillers))]
				t.Run(string(kind)+"/"+string(mode)+path, func(t *testing.T) {
					f := setup(t)
					handle, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: kind, Value: digits})
					require.NoError(t, err)
					before, err := f.v.List(t.Context())
					require.NoError(t, err)
					quoted := strconv.Quote(handle)
					doc := func(saved string) string {
						return `{"a":[[],` + space + saved + space + `,` + control + `,9007199254740993,` + digits + `.00e+2,` + filler + `],"b":{}` + space + `,"c":true}`
					}
					inner, want := doc(digits), doc(quoted)
					data := fmt.Sprintf(`{"bare":%s,"quoted":%q,"id":9007199254740993,"doc":%q,"nested":%q}`,
						digits, digits, inner, fmt.Sprintf(`{"stdout":%q}`, inner))
					var body string
					switch path {
					case anth:
						body = `{"messages":[{"role":"assistant","content":[{"type":"tool_use","input":` + data + `}]}]}`
					case chat:
						body = `{"messages":[{"role":"tool","content":"ok","meta":` + data + `}]}`
					case resp:
						body = `{"input":[{"type":"function_call_output","output":"ok","meta":` + data + `}]}`
					}
					sent, _ := f.post(exchange{mode: mode, path: path, body: body, reply: `{}`})
					var wire map[string]any
					require.NoError(t, json.Unmarshal([]byte(sent), &wire))
					got := findObject(wire, "nested")
					require.NotNil(t, got)
					require.Equal(t, handle, got["bare"])
					require.Equal(t, handle, got["quoted"])
					require.Equal(t, want, got["doc"])
					nestedText, ok := got["nested"].(string)
					require.True(t, ok)
					var nested map[string]string
					require.NoError(t, json.Unmarshal([]byte(nestedText), &nested))
					require.Equal(t, map[string]string{"stdout": want}, nested)
					require.Equal(t, 3, strings.Count(sent, "9007199254740993"))
					after, err := f.v.List(t.Context())
					require.NoError(t, err)
					require.Equal(t, before, after)
				})
			}
		}
	}
}

func findObject(v any, key string) map[string]any {
	switch t := v.(type) {
	case map[string]any:
		if _, ok := t[key]; ok {
			return t
		}
		for _, child := range t {
			if found := findObject(child, key); found != nil {
				return found
			}
		}
	case []any:
		for _, child := range t {
			if found := findObject(child, key); found != nil {
				return found
			}
		}
	}
	return nil
}

func TestDiscoveryUsesDecodedStrings(t *testing.T) {
	f := setup(t)
	for _, text := range []string{
		`{"stdout":"new\u0040example.invalid"}`,
		`run "check" for another@example.invalid`,
	} {
		sent, _ := f.post(exchange{
			path: resp, reply: `{}`,
			body: fmt.Sprintf(`{"input":[{"type":"function_call_output","output":%q}]}`, text),
		})
		require.NotContains(t, sent, "example.invalid")
		require.Contains(t, sent, "⟦EMAIL:")
	}
}
