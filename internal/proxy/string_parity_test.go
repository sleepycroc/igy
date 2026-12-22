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

func TestPasswordAcrossQuotes(t *testing.T) {
	const secret = `fakea"bc"d123`
	for _, format := range []string{`%s`, `[INFO] %s done`, `{"stdout":%q}`} {
		t.Run(format, func(t *testing.T) {
			f := setup(t)
			h, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: secret})
			require.NoError(t, err)
			require.Equal(t, fmt.Sprintf(format, h), forwarded(t, f, resp, fmt.Sprintf(format, secret)))
		})
	}
}

func TestLiteralAndEscapedTextShareLine(t *testing.T) {
	f := setup(t)
	const path = `fake\new-pass`
	h, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: path})
	require.NoError(t, err)
	got := forwarded(t, f, resp, path+` and fake\u0040example.invalid`)
	require.Equal(t, h+" and "+f.mail, got)
}

func TestProseIsNotANumberSlot(t *testing.T) {
	f := setup(t)
	got := forwarded(t, f, resp, "total: 1701011000000, hi")
	require.Regexp(t, `^total: ⟦RRN:[^⟧]+⟧, hi$`, got)
}

func TestSerializedKeyNotice(t *testing.T) {
	f := setup(t)
	sent, _ := f.post(exchange{
		path: resp, reply: `{}`,
		body: `{"input":"{\"stdout\":\"[INFO] api_key=sk-proj-FAKEonlyGateIgy7777777777706\"}"}`,
	})
	require.Contains(t, sent, `, truncated, quoted`)
}

func TestNormalizedPhoneRestorationNotice(t *testing.T) {
	f := setup(t)
	h, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PHONE, Value: "+1 (202) 555.0175"})
	require.NoError(t, err)
	sent, _ := f.post(exchange{
		path: anth, reply: `{}`,
		body: `{"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"k","input":{"phone":"+12025550175"}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"k","content":"ok"}]}]}`,
	})
	require.Contains(t, sent, `[igy] restored: `+h)
}

func TestQuotedAssignmentDiscovery(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		kind        token.Type
	}{
		{"API_KEY", "fakeOpaqueValue5xy", token.KEY},
		{"PASSWORD", "fakeWord5xyz", token.PW},
	} {
		for _, format := range []string{`%s`, `{"stdout":%q}`} {
			t.Run(tc.name+format, func(t *testing.T) {
				f := setup(t)
				line := tc.name + `="` + tc.value + `"`
				got := forwarded(t, f, resp, fmt.Sprintf(format, line))
				spans := token.Scan(got)
				require.Len(t, spans, 1)
				require.Equal(t, tc.kind, spans[0].Token.Type())
				h := token.Format(spans[0].Token)
				entry, err := f.v.Resolve(t.Context(), h)
				require.NoError(t, err)
				require.Equal(t, tc.value, entry.Value)
				require.Equal(t, fmt.Sprintf(format, strings.ReplaceAll(line, tc.value, h)), got)
			})
		}
	}
}

func TestSavedLiteralsNeverBreakJSON(t *testing.T) {
	for _, literal := range []string{"true", "false", "null"} {
		for _, doc := range []string{`[true,false,null,17]`, `{"stdout":"[true,false,null,17]"}`} {
			t.Run(literal+doc, func(t *testing.T) {
				f := setup(t)
				_, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: literal})
				require.NoError(t, err)
				f.refused(exchange{path: resp, mode: proxy.Restore, body: fmt.Sprintf(`{"input":%q}`, doc)})
			})
		}
	}
}

func TestProxiedJSONStructure(t *testing.T) {
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		for _, route := range []struct{ path, body string }{
			{anth, `{"messages":[{"role":"user","content":[{"type":"tool_result","content":%q}]}]}`},
			{chat, `{"messages":[{"role":"tool","content":%q}]}`},
			{resp, `{"input":[{"type":"function_call_output","output":%q}]}`},
		} {
			t.Run(string(mode)+route.path, func(t *testing.T) {
				f := setup(t)
				doc := func(value string) string {
					return fmt.Sprintf(`[true,false,null,17,{"inner":[%q,{},[]],"stdout":%q}]`, value,
						fmt.Sprintf(`[null,%q,false,17]`, value))
				}
				sent, _ := f.post(exchange{path: route.path, mode: mode, body: fmt.Sprintf(route.body, doc(fake)), reply: `{}`})
				text, _, _ := strings.Cut(resultText(t, route.path, sent), "\n[igy]")
				require.JSONEq(t, doc(f.pw), text)
			})
		}
	}
}
