package proxy_test

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/proxy"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

// Review 18: a saved number only a detector finds (the bare spelling of a
// saved PHONE) inside a JSON Lines record, a standalone quoted record or a
// tool result's inline record is refused, as on f7a8f05, never forwarded in
// a record its bare handle broke, and the vault is unchanged. A lone
// document still gets the quoted handle.
func TestSavedNumberInRecordRefused(t *testing.T) {
	const number = "378282246310005"
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		for _, path := range []string{anth, chat, resp} {
			t.Run(fmt.Sprint(mode, path), func(t *testing.T) {
				f := setup(t)
				h, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PHONE, Value: "378-282-246310005"})
				require.NoError(t, err)
				_, err = f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PHONE, Value: number})
				require.NoError(t, err)
				for _, body := range []string{
					userMessages(t, "["+number+"]\n[2]"),
					userMessages(t, "[2]\n["+number+"]"),
					userMessages(t, `"[`+number+`]"`),
					toolResult(t, path, `INFO {"n":`+number+`} done`),
				} {
					before := vaultState(t, f.cfg.Paths.VaultDB)
					f.refused(exchange{mode: mode, path: path, body: body})
					require.Equal(t, before, vaultState(t, f.cfg.Paths.VaultDB), body)
				}
				sent, _ := f.post(exchange{mode: mode, path: path, body: userMessages(t, "["+number+"]"), reply: `{}`})
				require.Equal(t, []string{`["` + h + `"]`}, userContents(t, sent))
			})
		}
	}
}

// toolResult is a request whose only model-bound text is one tool result.
func toolResult(t *testing.T, path, output string) string {
	t.Helper()
	var body map[string]any
	switch path {
	case anth:
		body = map[string]any{"messages": []any{
			map[string]any{"role": "assistant", "content": []any{
				map[string]any{"type": "tool_use", "id": "c", "name": "run", "input": map[string]any{}},
			}},
			map[string]any{"role": "user", "content": []any{
				map[string]any{"type": "tool_result", "tool_use_id": "c", "content": output},
			}},
		}}
	case chat:
		body = map[string]any{"messages": []any{map[string]any{"role": "tool", "tool_call_id": "c", "content": output}}}
	default:
		body = map[string]any{"input": []any{map[string]any{"type": "function_call_output", "call_id": "c", "output": output}}}
	}
	body["model"] = "fake"
	data, err := json.Marshal(body)
	require.NoError(t, err)
	return string(data)
}
