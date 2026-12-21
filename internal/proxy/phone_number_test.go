package proxy_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/proxy"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

func TestSeparatedPhoneNumber(t *testing.T) {
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		for _, spelling := range []string{"1-202-555-0175", "+1 (202) 555-0175"} {
			t.Run(string(mode)+"/"+spelling, func(t *testing.T) {
				f := setup(t)
				handle, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PHONE, Value: spelling})
				require.NoError(t, err)
				if spelling == "1-202-555-0175" {
					again, addErr := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PHONE, Value: "12025550175"})
					require.NoError(t, addErr)
					require.Equal(t, handle, again)
				}
				sent, _ := f.post(exchange{
					mode: mode, path: anth, reply: `{}`,
					body: `{"model":"fake","max_tokens":64,"messages":[{"role":"user","content":"check test data"},{"role":"assistant","content":[{"type":"tool_use","name":"lookup","id":"tool1","input":{"phone":12025550175}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"tool1","content":"not found"}]}]}`,
				})
				require.NotContains(t, sent, "12025550175")
				require.Contains(t, sent, `"phone":"`+handle+`"`)
			})
		}
	}
}

func TestSeparatedPhoneInSerializedHistory(t *testing.T) {
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		for path, body := range map[string]string{
			chat: `{"model":"fake","messages":[{"role":"assistant","tool_calls":[{"type":"function","id":"call1","function":{"name":"lookup","arguments":"{\"phone\":12025550175}"}}]},{"role":"tool","tool_call_id":"call1","content":"done"}]}`,
			resp: `{"model":"fake","input":[{"type":"function_call","name":"lookup","call_id":"call1","arguments":"{}"},{"type":"function_call_output","call_id":"call1","output":"{\"phone\":12025550175}"}]}`,
		} {
			t.Run(string(mode)+path, func(t *testing.T) {
				f := setup(t)
				handle, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PHONE, Value: "1-202-555-0175"})
				require.NoError(t, err)
				sent, _ := f.post(exchange{mode: mode, path: path, body: body, reply: `{}`})
				require.NotContains(t, sent, "12025550175")
				require.Contains(t, sent, `{\"phone\":\"`+handle+`\"}`)
			})
		}
	}
}

func (f *fixture) refused(x exchange) string {
	t := f.t
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("unsafe serialized number forwarded")
	}))
	defer up.Close()
	base, err := url.Parse(up.URL)
	require.NoError(t, err)
	cfg := f.cfg
	cfg.Proxy.AnthropicBaseURL, cfg.Proxy.OpenAIBaseURL = *base, *base
	handler, err := proxy.New(cfg, f.v, x.mode)
	require.NoError(t, err)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, x.path, strings.NewReader(x.body)))
	require.Equal(t, http.StatusBadRequest, rec.Code)
	return rec.Body.String()
}
