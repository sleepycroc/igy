package proxy_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/proxy"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

// Review 6 W1 and W3: brackets, braces, quotes and percent escapes are part
// of a saved string, never delimiters for a separate number layer.
func TestWholeStringMasking(t *testing.T) {
	for _, tc := range []struct{ saved, input, want string }{
		{"fake[]breeze", "fake[]breeze", "%s"},
		{"fake{}breeze", "fake{}breeze", "%s"},
		{`fake["abc"]breeze`, `fake["abc"]breeze`, "%s"},
		{`"FakeAlphaBay"`, `"FakeAlphaBay"`, "%s"},
		{"fakePencil", "value=%66akePencil", "value=%s"},
	} {
		for _, path := range []string{anth, chat, resp} {
			t.Run(path+"/"+tc.input, func(t *testing.T) {
				f := setup(t)
				h, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: tc.saved})
				require.NoError(t, err)
				require.Equal(t, fmt.Sprintf(tc.want, h), forwarded(t, f, path, tc.input))
			})
		}
	}
}

// Review 6 W2: discovery sees the entire assignment, not a bracket-split part.
func TestDiscoveryKeepsEntireAssignment(t *testing.T) {
	for _, tc := range []struct{ name, value string }{
		{"PASSWORD", "[]FakeGamma345xyz"},
		{"API_KEY", "{}FakeDelta345xyz"},
		{"PASSWORD", "Alpha[]BetaFake"},
	} {
		for _, path := range []string{anth, chat, resp} {
			t.Run(path+"/"+tc.value, func(t *testing.T) {
				f := setup(t)
				got := forwarded(t, f, path, tc.name+`="`+tc.value+`"`)
				spans := token.Scan(got)
				require.Len(t, spans, 1)
				h := token.Format(spans[0].Token)
				require.Equal(t, tc.name+`="`+h+`"`, got)
				r, err := f.v.Resolve(t.Context(), h)
				require.NoError(t, err)
				require.Equal(t, tc.value, r.Value)
			})
		}
	}
}

// Review 6 W4: a preceding empty container must not change how a serialized
// document is edited. Only the complete saved number becomes a JSON string.
func TestSerializedNumberAfterEmptySibling(t *testing.T) {
	for _, path := range []string{anth, chat, resp} {
		t.Run(path, func(t *testing.T) {
			f := setup(t)
			h, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: "82376149"})
			require.NoError(t, err)
			for doc, want := range map[string]string{
				`[[], 82376149]`:                  `[[], "` + h + `"]`,
				`{"a":{},"b":82376149}`:           `{"a":{},"b":"` + h + `"}`,
				`{"a":[],"b":82376149.00e+2}`:     `{"a":[],"b":82376149.00e+2}`,
				`[[],` + "\t" + `82376149.00e+2]`: `[[],` + "\t" + `82376149.00e+2]`,
			} {
				require.Equal(t, want, forwarded(t, f, path, doc))
			}
		})
	}
}

// Review 6 W5: an opaque PHONE/CARD/RRN registration has no numeric alias,
// and digits failing the type's validator are no alias either.
func TestInvalidAliasesLeaveNumbersAlone(t *testing.T) {
	for _, tc := range []struct {
		kind          token.Type
		saved, number string
	}{
		{token.PHONE, "80--80", "8080"},
		{token.CARD, "(8080)", "8080"},
		{token.RRN, "80--80", "8080"},
		{token.CARD, "4111-1111-1111-1112", "4111111111111112"},
		{token.RRN, "900101-1000007", "9001011000007"},
	} {
		t.Run(string(tc.kind)+tc.saved, func(t *testing.T) {
			f := setup(t)
			_, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: tc.kind, Value: tc.saved})
			require.NoError(t, err)
			body := strings.ReplaceAll(`{"input":"{\"port\":N}","meta":{"port":N}}`, "N", tc.number)
			sent, _ := f.post(exchange{path: resp, body: body, reply: `{}`})
			require.Contains(t, sent, `"port":`+tc.number)
			require.Contains(t, sent, `\"port\":`+tc.number)
		})
	}
}

// A saved value spanning several tokens of a serialized document cannot be
// replaced without changing its structure, so the request is refused.
func TestSavedValueAcrossTokensRefused(t *testing.T) {
	for saved, doc := range map[string]string{
		"17,true": "[17,true]",
		`1,"ab"`:  `[1,"ab"]`,
		`"x":5`:   `{"x":5}`,
		"5]":      `{"a":[5]}`,
	} {
		t.Run(saved, func(t *testing.T) {
			f := setup(t)
			_, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: saved})
			require.NoError(t, err)
			f.refused(exchange{path: resp, mode: proxy.Restore, body: fmt.Sprintf(`{"input":%q}`, doc)})
		})
	}
}

// Review 7 X1: indexing a restore-mode tool call must not detect or register
// anything from a serialized number, so a later identical request is unchanged.
func TestCallIndexingRegistersNothingFromNumbers(t *testing.T) {
	for path, format := range map[string]string{
		anth: `{"model":"fake","max_tokens":64,"messages":[{"role":"user","content":"check"},{"role":"assistant","content":[{"type":"tool_use","name":"lookup","id":"k","input":%s}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"k","content":"ok"}]}]}`,
		chat: `{"model":"fake","messages":[{"role":"assistant","tool_calls":[{"type":"function","id":"k","function":{"name":"lookup","arguments":%q}}]},{"role":"tool","tool_call_id":"k","content":"ok"}]}`,
		resp: `{"model":"fake","input":[{"type":"function_call","name":"lookup","call_id":"k","arguments":%q},{"type":"function_call_output","call_id":"k","output":"ok"}]}`,
	} {
		for _, number := range []string{"1701011000000", "-4111111111111111", "8001011234567"} {
			t.Run(path+number, func(t *testing.T) {
				f := setup(t)
				_, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.CARD, Value: "4111111111111111"})
				require.NoError(t, err)
				before, err := f.v.List(t.Context())
				require.NoError(t, err)
				plain := fmt.Sprintf(format, `{"code":`+number+`}`)
				serialized := fmt.Sprintf(format, fmt.Sprintf(`{"stdout":%q}`, `{"id":`+number+`.0}`))
				first, _ := f.post(exchange{mode: proxy.Restore, path: path, body: plain, reply: `{}`})
				middle, _ := f.post(exchange{mode: proxy.Restore, path: path, body: serialized, reply: `{}`})
				again, _ := f.post(exchange{mode: proxy.Restore, path: path, body: plain, reply: `{}`})
				require.Equal(t, first, again)
				require.NotContains(t, middle, "[igy] restored")
				after, err := f.v.List(t.Context())
				require.NoError(t, err)
				require.Equal(t, before, after)
			})
		}
	}
}

// Review 7 X2: a number beside a string must not change how the string is
// masked; the stored backslash-n password is masked as without the number.
func TestNumberSiblingKeepsStringMasking(t *testing.T) {
	for _, doc := range []string{
		`{"text":"fake\nBreeze","i":5}`,
		`["fake\nBreeze",5]`,
		`{"i":[1.5e3],"text":"x fake\nBreeze y"}`,
	} {
		for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
			for _, path := range []string{anth, chat, resp} {
				t.Run(string(mode)+path+doc, func(t *testing.T) {
					f := setup(t)
					h, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: `fake\nBreeze`})
					require.NoError(t, err)
					body := fmt.Sprintf(`{"model":"fake","messages":[{"role":"user","content":%q}]}`, doc)
					if path == resp {
						body = fmt.Sprintf(`{"model":"fake","input":%q}`, doc)
					}
					sent, _ := f.post(exchange{mode: mode, path: path, body: body, reply: `{}`})
					require.NotContains(t, sent, "Breeze")
					require.Contains(t, sent, h)
				})
			}
		}
	}
}

// Review 7 X3: root generation controls are never rewritten, so one equal to
// a saved value or its numeric alias refuses the request; others pass.
func TestSavedRootControlRefused(t *testing.T) {
	for _, tc := range []struct {
		path, field, literal string
		entry                vault.Entry
	}{
		{chat, "seed", "82376149", vault.Entry{Type: token.PW, Value: "82376149"}},
		{anth, "max_tokens", "4111111111111111", vault.Entry{Type: token.CARD, Value: "4111 1111 1111 1111"}},
		{resp, "max_output_tokens", "12025550175", vault.Entry{Type: token.PHONE, Value: "+1 (202) 555-0175"}},
	} {
		t.Run(tc.path+tc.field, func(t *testing.T) {
			f := setup(t)
			_, err := f.v.GetOrCreate(t.Context(), tc.entry)
			require.NoError(t, err)
			body := `{"model":"fake","messages":[{"role":"user","content":"hello"}],"input":"hello","` + tc.field + `":%s}`
			for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
				refusal := f.refused(exchange{mode: mode, path: tc.path, body: fmt.Sprintf(body, tc.literal)})
				require.Contains(t, refusal, "[igy] blocked: cannot mask request. Field "+tc.field+" holds a saved value")
				sent, _ := f.post(exchange{mode: mode, path: tc.path, body: fmt.Sprintf(body, "5"), reply: `{}`})
				require.Contains(t, sent, `"`+tc.field+`":5`)
			}
		})
	}
}
