package proxy_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

func TestOpaqueCardDoesNotRegisterSuffix(t *testing.T) {
	f := setup(t)
	handle, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.CARD, Value: "**** **** **** 2048"})
	require.NoError(t, err)

	sent, _ := f.post(exchange{
		path: anth, reply: `{}`,
		body: `{"model":"fake","max_tokens":2048,"messages":[{"role":"user","content":"hello 2048"},{"role":"assistant","content":[{"type":"tool_use","input":{"size":2048,"card":"**** **** **** 2048"}}]}]}`,
	})
	require.Contains(t, sent, `"max_tokens":2048`)
	require.Contains(t, sent, `"size":2048`)
	require.Contains(t, sent, "hello 2048")
	require.Contains(t, sent, `"card":"`+handle+`"`)
}

func TestNumericControlsStayOutsideHistory(t *testing.T) {
	for path, history := range map[string]string{
		anth: `"messages":[{"role":"user","content":"hello"}],"system":"code 2048"`,
		chat: `"messages":[{"role":"tool","content":"code 2048"}]`,
		resp: `"input":[{"type":"function_call_output","output":"code 2048"}]`,
	} {
		t.Run(path, func(t *testing.T) {
			f := setup(t)
			handle, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: "2048"})
			require.NoError(t, err)
			const fields = `"max_tokens":2048,"max_output_tokens":2048,"temperature":0.2048,"top_p":0.2048,"seed":2048,"n":2048,"thinking":{"budget_tokens":2048}`
			sent, _ := f.post(exchange{path: path, body: `{` + fields + `,` + history + `}`, reply: `{}`})
			for _, field := range []string{`"max_tokens":2048`, `"max_output_tokens":2048`, `"temperature":0.2048`, `"top_p":0.2048`, `"seed":2048`, `"n":2048`, `"budget_tokens":2048`} {
				require.Contains(t, sent, field)
			}
			require.Contains(t, sent, "code "+handle)
		})
	}
}
