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

func (f *fixture) postUserText(mode proxy.Mode, messages ...string) []string {
	f.t.Helper()
	sent, _ := f.post(exchange{path: chat, mode: mode, body: chatBody(messages), reply: `{}`})
	return maskedUserText(f.t, sent, len(messages))
}

func chatBody(messages []string) string {
	parts := make([]string, len(messages))
	for i, text := range messages {
		parts[i] = fmt.Sprintf(`{"role":"user","content":%q}`, text)
	}
	return `{"messages":[` + strings.Join(parts, ",") + `]}`
}

func maskedUserText(t *testing.T, sent string, count int) []string {
	t.Helper()
	got := userContents(t, sent)
	require.Len(t, got, count)
	for i := range got {
		got[i], _ = splitNotices(got[i])
	}
	return got
}

// Main's conversations: only the named values change.
// Bind each KEY to its bare replay, then check the complete wire spelling.
func TestRequestOriginalOwnership(t *testing.T) {
	const option = "client --password Raven73"
	const assignment = "API_KEY=Raven73"
	for _, tc := range []struct {
		values   string
		messages []string
	}{
		{"", []string{`{"n":1,"password":"fake\u0041Breeze"}`, "fakeABreeze"}},
		{"", []string{`{"password":"[95317]","n":2}`, "[95317]"}},
		{"", []string{`{"password":"[84206]"}`, "[84206]"}},
		{"", []string{`{"password":":true","ok":true}`}},
		{"", []string{`{"password":"[42]","n":[42]}`}},
		{"Siskin726", []string{`{"password":"true","k":"API_KEY=Siskin726"}`, `{"n":true}`}},
		{"Siskin726", []string{`{"password":"42","k":"API_KEY=Siskin726"}`, `{"n":42}`}},
		{"Siskin726", []string{`{"n":false}`, `{"msg":"--password als","k":"API_KEY=Siskin726"}`}},
		{"Siskin726", []string{`{"password":"ull","k":"API_KEY=Siskin726"}`, `{"n":null}`}},
		{"Siskin726", []string{`{"password":"e3","k":"API_KEY=Siskin726"}`, `{"n":1e3}`}},
		{"Siskin726", []string{`{"msg":"--password \"Siskin726\"","password":"API_KEY=Siskin726"}`}},
		{"Siskin726", []string{`{"msg":"--password \"Siskin726\"","password":"API_KEY=Siskin726","n":9}`}},
		{"Siskin726", []string{`{"msg":"--password \"Siskin726\"","n":9,"password":"API_KEY=Siskin726"}`}},
		{"Siskin726", []string{`{"msg":"--password \"Siskin726\""}`, "API_KEY=Siskin726"}},
		{"Siskin726", []string{`{"msg":"pw \"Siskin726\"","password":"API_KEY=Siskin726"}`}},
		{"Siskin726", []string{`{"msg":"Authorization: Bearer \"Siskin726\"","password":"API_KEY=Siskin726","n":9}`}},
		{"", []string{`{"msg":"--password \"$PASSWORD\""}`, `{"msg":"--password \"xxx\"","n":9}`}},
		{"", []string{`{"msg":"--password \"changeme\""}`, `{"msg":"--password \"${DB_PASSWORD}\"","n":9}`}},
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
				got := f.postUserText(mode, tc.messages...)
				values := strings.Fields(tc.values)
				// With two lines main also registers the serialized assignment.
				// Single-value requests must not learn a delimiter as a second entry.
				if len(values) <= 1 {
					entries, listErr := v.List(ctx)
					require.NoError(t, listErr)
					require.Len(t, entries, len(values))
				}
				if len(values) == 0 {
					require.Equal(t, tc.messages, got)
					return
				}
				var pairs []string
				for _, value := range values {
					h := f.postUserText(mode, value)[0]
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
