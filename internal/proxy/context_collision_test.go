package proxy_test

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/proxy"
	"github.com/sleepycroc/igy/internal/token"
)

func TestContextPreservesProtocol(t *testing.T) {
	f := setup(t)
	e, err := engine.New(f.cfg, f.v)
	require.NoError(t, err)
	const request = `{"model":"fake","messages":[{"role":"user","content":"--password %s"},` +
		`{"role":"user","content":"API_KEY=Siskin726"},` +
		`{"role":"assistant","tool_calls":[{"id":"call_a","type":"function",` +
		`"function":{"name":"bash","arguments":"{\"command\":\"echo ok\"}"}}]},` +
		`{"role":"tool","tool_call_id":"call_a","content":"ok"}]}`
	for _, value := range []string{"arguments", "argument", "user", "role", "content", "model"} {
		for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
			t.Run(string(mode)+"/"+value, func(t *testing.T) {
				stage := proxy.DocumentFixture{Engine: e, Vault: f.v.Staged()}
				sent := stage.MaskChat(t, mode, fmt.Sprintf(request, value))
				require.Contains(t, sent, `"arguments":"{\"command\":\"echo ok\"}"`)
				require.Contains(t, sent, `"model":"fake"`)
				key, lookupErr := stage.Vault.Lookup(t.Context(), token.KEY, "Siskin726")
				require.NoError(t, lookupErr)
				require.Equal(t, []string{"--password " + value, "API_KEY=" + key}, maskedUserText(t, sent, 2))
				list, listErr := stage.Vault.List(t.Context())
				require.NoError(t, listErr)
				require.Len(t, list, 3) // the two seeds and the independent KEY
			})
		}
	}
}

func TestContextChecksCarrierCopies(t *testing.T) {
	f := setup(t)
	e, err := engine.New(f.cfg, f.v)
	require.NoError(t, err)
	for _, tc := range []struct{ value, other string }{
		{"AB33", `"A\u004233"`},
		{"AB33", `"prefixAB33"`},
		{"AB33", `"{\"note\":\"A\\u004233\"}"`},
		{"u0042", `"\u0042"`},
		{"4B", `"%4B"`},
		{"Dawn9R", `"Dawn9R"`},
	} {
		t.Run(tc.other, func(t *testing.T) {
			stage := proxy.DocumentFixture{Engine: e, Vault: f.v.Staged()}
			body := `{"messages":[{"role":"user","content":"--password ` + tc.value +
				`"},{"role":"user","content":` + tc.other + `}]}`
			sent := stage.MaskChat(t, proxy.Restore, body)
			require.Equal(t, userContents(t, body), userContents(t, sent))
			require.Zero(t, stage.Vault.StagedRevision())
		})
	}
}

func TestContextKeepsDeclaredTool(t *testing.T) {
	f := setup(t)
	e, err := engine.New(f.cfg, f.v)
	require.NoError(t, err)
	const body = `{"tools":[{"type":"function","function":{"name":"bash"}}],` +
		`"messages":[{"role":"user","content":"--password bash"}]}`
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		t.Run(string(mode), func(t *testing.T) {
			stage := proxy.DocumentFixture{Engine: e, Vault: f.v.Staged()}
			sent := stage.MaskChat(t, mode, body)
			require.Contains(t, sent, `"name":"bash"`)
			require.Equal(t, []string{"--password bash"}, userContents(t, sent))
			require.Zero(t, stage.Vault.StagedRevision())
		})
	}
}
