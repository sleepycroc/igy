package proxy_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/proxy"
	"github.com/sleepycroc/igy/internal/token"
)

func TestContextToolNames(t *testing.T) {
	f := setup(t)
	e, err := engine.New(f.cfg, f.v)
	require.NoError(t, err)
	const body = `{"tools":[{"type":"function","function":{"name":%q}}],` +
		`"messages":[{"role":"user","content":"--password bash"}]}`
	for _, name := range []string{"bash-run", "run-bash", "my-bash-tool"} {
		for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
			t.Run(string(mode)+"/"+name, func(t *testing.T) {
				stage := proxy.DocumentFixture{Engine: e, Vault: f.v.Staged()}
				got := stage.MaskChat(t, mode, fmt.Sprintf(body, name))
				require.Contains(t, got, fmt.Sprintf(`"name":%q`, name))
			})
		}
	}
}

func TestContextHistoryKeyReplay(t *testing.T) {
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		t.Run(string(mode), func(t *testing.T) {
			f := setup(t)
			e, err := engine.New(f.cfg, f.v)
			require.NoError(t, err)
			post := func(text string) string {
				stage := proxy.DocumentFixture{Engine: e, Vault: f.v.Staged()}
				sent := stage.MaskChat(t, mode, chatBody([]string{text}))
				require.NoError(t, stage.Vault.Commit(t.Context()))
				return maskedUserText(t, sent, 1)[0]
			}
			first := post("--password ':tr'")
			pw, lookupErr := f.v.Lookup(t.Context(), token.PW, ":tr")
			require.NoError(t, lookupErr)
			require.Equal(t, "--password '"+pw+"'", first)
			const doc = `{"ok":true,"k":"API_KEY=Siskin726"}`
			got := post(doc)
			key := post(siblingKey)
			id, parseErr := token.Parse(key)
			require.NoError(t, parseErr)
			require.Equal(t, token.KEY, id.Type())
			require.Equal(t, []string{strings.Replace(doc, siblingKey, key, 1)}, []string{got})
		})
	}
}

func TestContextQuotedKeySelection(t *testing.T) {
	const option = `--password '"color"'`
	const doc = `{"color":"red"}`
	t.Run("scrub", func(t *testing.T) {
		f := setup(t)
		e, err := engine.New(f.cfg, f.v)
		require.NoError(t, err)
		got := replayScrub(t, e, []string{option, doc})
		require.Equal(t, []string{doc}, got[1:])
	})
	t.Run("hook", func(t *testing.T) {
		_, store := replayVault(t)
		require.NoError(t, store.Close())
		masked := replayInput(t, option+"\n"+doc)
		require.True(t, strings.HasSuffix(masked, "\n"+doc), masked)
	})
}

func TestContextOwnerSurvivesLaterAssignment(t *testing.T) {
	_, store := replayVault(t)
	require.NoError(t, store.Close())
	first := replayInput(t, "--password hunter2")
	handle := strings.TrimPrefix(first, "--password ")
	id, err := token.Parse(handle)
	require.NoError(t, err)
	require.Equal(t, token.PW, id.Type())
	require.Equal(t, handle, replayInput(t, "hunter2"))
	require.Equal(t, "prefix_hunter2", replayInput(t, "prefix_hunter2"))
	require.Equal(t, "API_KEY="+handle, replayInput(t, "API_KEY=hunter2"))
	require.Equal(t, "prefix_"+handle, replayInput(t, "prefix_hunter2"))
}

func TestContextPromotion(t *testing.T) {
	for _, encoded := range []string{`Swi%66t7`, `{"key":"Swi\u0066t7"}`} {
		for _, surface := range []string{"hook", string(proxy.Restore), string(proxy.MaskOnly)} {
			t.Run(surface+"/"+encoded, func(t *testing.T) {
				cfg, v := replayVault(t)
				t.Cleanup(func() { require.NoError(t, v.Close()) })
				e, err := engine.New(cfg, v)
				require.NoError(t, err)
				post := func(text string) string {
					if surface == "hook" {
						return replayInput(t, text)
					}
					stage := proxy.DocumentFixture{Engine: e, Vault: v.Staged()}
					sent := stage.MaskChat(t, proxy.Mode(surface), chatBody([]string{text}))
					require.NoError(t, stage.Vault.Commit(t.Context()))
					return maskedUserText(t, sent, 1)[0]
				}
				first := post("--password Swift7")
				handle, err := v.Lookup(t.Context(), token.PW, "Swift7")
				require.NoError(t, err)
				require.Equal(t, "--password "+handle, first)
				require.Equal(t, "API_KEY="+handle, post("API_KEY=Swift7"))
				want := handle
				if strings.HasPrefix(encoded, "{") {
					want = fmt.Sprintf(`{"key":%q}`, handle)
				}
				require.Equal(t, want, post(encoded))
			})
		}
	}
}
