package proxy_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/proxy"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

func TestOriginalSiblingNotice(t *testing.T) {
	const doc = `{"password":"abc","z":"API_KEY=abc","n":1}`
	const h = "⟦KEY:unknown_#0⟧"
	want := strings.ReplaceAll(doc, "abc", h) +
		"\n[igy] masked: key in model-bound text -> " + h + ", unknown format" +
		"\n[igy] token info: " + h + " = key, unknown format"
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		body := fmt.Sprintf(`{"model":"fake","messages":[{"role":"user","content":%q}]}`, doc)
		group := wireGroup{Mode: mode, Rows: []wireCase{{Path: chat, Input: body}}}
		got := group.capture(t, wireConfig(t))
		require.Equal(t, []string{want}, userContents(t, got[0]))
	}
}

// Main's P, T, V and Z conversations: only the named values change.
// Bind each KEY to its bare replay, then check the complete wire spelling.
func TestRequestOriginalOwnership(t *testing.T) {
	const option = "client --password Raven73"
	const assignment = "API_KEY=Raven73"
	for _, tc := range []struct {
		values   string
		messages []string
	}{
		{"Frost88 Stone28", []string{`{"password":"API_KEY=Frost88\nAPI_KEY=Stone28","n":9}`}},
		{"Frost88 Stone28", []string{`{"password":"API_KEY=Frost88\nAPI_KEY=Stone28"}`}},
		{"Spruce735", []string{`{"password":"log\nAPI_KEY=Spruce735"}`}},
		{"Spruce735", []string{`{"password":"{\"msg\":\"API_KEY=Spruce735\"}","n":4}`}},
		{"Spruce735", []string{`{"password":"{\"msg\":\"API_KEY=Spruce735\"}"}`}},
		{"Spruce735", []string{`{"password":"[\"API_KEY=Spruce735\"]","n":4}`}},
		{"Spruce735", []string{`{"password":"\"API_KEY=Spruce735\"","n":4}`}},
		{"Spruce735", []string{`{"password":"{\"msg\":\"API_KEY=Spruce735\",\"count\":1}","n":4}`}},
		{"Raven73", []string{`{"password":"Raven73","z":"API_KEY=Raven73","n":1}`}},
		{"Raven73", []string{`{"password":"Raven73","z":"API_KEY=Raven73"}`}},
		{"Raven73", []string{`{"a":"API_KEY=Raven73","password":"Raven73","n":1}`}},
		{"Raven73", []string{option, assignment}},
		{"Raven73", []string{assignment, option}},
		{"Raven73", []string{"Authorization: Bearer Raven73", assignment}},
		{"Raven73", []string{option, `{"password":"API_KEY=Raven73","n":9}`}},
	} {
		for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
			t.Run(string(mode)+"/"+strings.Join(tc.messages, "/"), func(t *testing.T) {
				ctx := t.Context()
				cfg := wireConfig(t)
				v, err := (vault.Options{}).Create(ctx, cfg.Paths.VaultDB, vault.Keys{})
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, v.Close()) })
				f := fixture{t: t, cfg: cfg, v: v}
				e, err := engine.New(cfg, v)
				require.NoError(t, err)
				post := func(messages ...string) []string {
					t.Helper()
					parts := make([]string, len(messages))
					for i, text := range messages {
						parts[i] = fmt.Sprintf(`{"role":"user","content":%q}`, text)
					}
					body := `{"messages":[` + strings.Join(parts, ",") + `]}`
					sent, _ := f.post(exchange{path: chat, mode: mode, body: body, reply: `{}`})
					got := userContents(t, sent)
					require.Len(t, got, len(messages))
					for i := range got {
						got[i], _ = splitNotices(got[i])
					}
					return got
				}
				got := post(tc.messages...)
				var pairs []string
				for _, value := range strings.Fields(tc.values) {
					h := post(value)[0]
					parsed, parseErr := token.Parse(h)
					require.NoError(t, parseErr)
					require.Equal(t, token.KEY, parsed.Type())
					pairs = append(pairs, value, h)
				}
				for i, original := range tc.messages {
					require.Equal(t, strings.NewReplacer(pairs...).Replace(original), got[i])
					restored, restoreErr := e.Restore(ctx, "", exitcheck.Command{}, got[i])
					require.NoError(t, restoreErr)
					require.Nil(t, restored.Block)
					require.Equal(t, original, restored.Text)
				}
			})
		}
	}
}
