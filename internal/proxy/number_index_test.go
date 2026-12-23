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

// Review 8 Y1: every accepted spelling of a saved value supplies its numeric
// form, including a later spelling deduplicated onto an existing handle.
func TestLaterSpellingCoversNumbers(t *testing.T) {
	for _, tc := range []struct {
		number    string
		spellings []string
		covered   bool
	}{
		{"12025550175", []string{"+1 (202) 555.0175", "1-202-555-0175"}, true},
		{"821012345678", []string{"010-1234-5678", "+82-10-1234-5678"}, true},
		{"12025550175", []string{"+1 (202) 555.0175"}, false},
	} {
		for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
			for path, format := range map[string]string{
				anth: `{"model":"fake","messages":[{"role":"assistant","content":[{"type":"tool_use","name":"lookup","id":"k","input":{"code":%s}}]}]}`,
				chat: `{"model":"fake","messages":[{"role":"tool","tool_call_id":"k","content":"{\"code\":%s}"}]}`,
				resp: `{"model":"fake","input":"hello","meta":{"code":%s}}`,
			} {
				t.Run(string(mode)+path+strings.Join(tc.spellings, "|"), func(t *testing.T) {
					f := setup(t)
					var handle string
					for _, spelling := range tc.spellings {
						h, err := f.v.Register(t.Context(), vault.Entry{Type: token.PHONE, Value: spelling})
						require.NoError(t, err)
						require.True(t, handle == "" || handle == h)
						handle = h
					}
					x := exchange{mode: mode, path: path, body: fmt.Sprintf(format, tc.number), reply: `{}`}
					if tc.covered && path == chat {
						require.Contains(t, f.refused(x), "[igy]")
						x.body = fmt.Sprintf(`{"messages":[{"role":"user","content":"hi","code":%s}]}`, tc.number)
					}
					sent, _ := f.post(x)
					root := fmt.Sprintf(`{"model":"fake","input":"hello","messages":[],"code":%s}`, tc.number)
					if !tc.covered {
						require.Contains(t, sent, tc.number)
						f.post(exchange{mode: mode, path: path, body: root, reply: `{}`})
						return
					}
					require.NotContains(t, sent, tc.number)
					require.Contains(t, sent, handle)
					require.Contains(t, f.refused(exchange{mode: mode, path: path, body: root}), "Field code holds a saved value")
				})
			}
		}
	}
}

// Review 8 Y2: every top-level scalar number is a request control, not only
// a fixed list of names, on known and unknown routes.
func TestEveryTopLevelNumberIsAControl(t *testing.T) {
	for _, tc := range []struct{ path, field string }{
		{chat, "top_logprobs"},
		{resp, "top_logprobs"},
		{resp, "max_tool_calls"},
		{anth, "vendor_budget"},
		{"/unknown", "anything"},
	} {
		t.Run(tc.path+tc.field, func(t *testing.T) {
			f := setup(t)
			_, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: "12"})
			require.NoError(t, err)
			body := `{"model":"fake","messages":[{"role":"user","content":"hello"}],"input":"hello","` + tc.field + `":%s}`
			for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
				require.Contains(t, f.refused(exchange{mode: mode, path: tc.path, body: fmt.Sprintf(body, "12")}),
					"Field "+tc.field+" holds a saved value")
				sent, _ := f.post(exchange{mode: mode, path: tc.path, body: fmt.Sprintf(body, "11"), reply: `{}`})
				require.Contains(t, sent, `"`+tc.field+`":11`)
			}
		})
	}
}

// Review 8 Y3: a short saved value never matches inside igy's placeholders,
// so unrelated serialized numbers pass as on f7a8f05.
func TestShortSavedValuesLeaveUnrelatedNumbers(t *testing.T) {
	for _, saved := range []string{"0", "1", "a", "`"} {
		for _, path := range []string{anth, chat, resp} {
			t.Run(path+saved, func(t *testing.T) {
				f := setup(t)
				_, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: saved})
				require.NoError(t, err)
				for _, doc := range []string{`[42]`, `{"v":42}`, `[42,43,44,45,46,47,48,49,52,53,54,55,56,57,58,59,62]`} {
					require.Equal(t, doc, forwarded(t, f, path, doc))
				}
			})
		}
	}
}

// Review 8 note: a serialized document with a repeated member name is still
// a document. Its numbers are matched, never scanned as text.
func TestDuplicateNamesKeepNumbersOutOfText(t *testing.T) {
	for _, path := range []string{anth, chat, resp} {
		t.Run(path, func(t *testing.T) {
			f := setup(t)
			h, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PHONE, Value: "1-202-555-0175"})
			require.NoError(t, err)
			require.Equal(t, `{"x":1,"x":"`+h+`"}`, forwarded(t, f, path, `{"x":1,"x":12025550175}`))
			before, err := f.v.List(t.Context())
			require.NoError(t, err)
			require.Equal(t, `{"id":123,"id":1701011000000.0}`, forwarded(t, f, path, `{"id":123,"id":1701011000000.0}`))
			after, err := f.v.List(t.Context())
			require.NoError(t, err)
			require.Equal(t, before, after)
		})
	}
}
