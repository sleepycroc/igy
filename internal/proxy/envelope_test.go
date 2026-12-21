package proxy_test

import (
	"encoding/json"
	"fmt"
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

func TestInvalidEnvelopesNeverForwarded(t *testing.T) {
	f := setup(t)
	h := quotedPassword(t, f)
	up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("unsafe request reached upstream") }))
	defer up.Close()
	base, err := url.Parse(up.URL)
	require.NoError(t, err)
	cfg := f.cfg
	cfg.Proxy.OpenAIBaseURL = *base
	handler, err := proxy.New(cfg, f.v, proxy.Restore)
	require.NoError(t, err)
	collision := fmt.Sprintf(`{%q:1,%q:2}`, quoted, h)
	wrapper := fmt.Sprintf(`{"stdout":%q}`, "INFO "+collision)
	for name, body := range map[string]string{
		"duplicate": `{"input":"one","input":"two"}`,
		"nested":    `{"input":[{"content":[{"text":"one","te\u0078t":"two"}]}]}`,
		"arguments": `{"input":[{"type":"function_call","arguments":"{\"a\":1,\"a\":2}"}]}`,
		"wrapped":   fmt.Sprintf(`{"input":[{"type":"function_call_output","output":%q}]}`, wrapper),
		"unicode":   fmt.Sprintf(`{"input":%q}`, "\u00a0"+collision+"\u00a0"),
	} {
		t.Run(name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, resp, strings.NewReader(body)))
			require.Equal(t, http.StatusBadRequest, rec.Code, body)
		})
	}
	for _, item := range []string{
		`{"type":"mcp_call","arguments":"{"}`,
		`{"type":"local_shell_call_output","output":"not JSON"}`,
		fmt.Sprintf(`{"type":"mcp_approval_request","arguments":%q}`, fmt.Sprintf(`{%q:1,%q:2}`, quoted, h)),
		fmt.Sprintf(`{"type":"function_call_output","output":%q}`, fmt.Sprintf(`[{%q:1,%q:2}]`, fake, f.pw)),
		fmt.Sprintf(`{"type":"function_call_output","output":%q}`, fmt.Sprintf("log\n{%q:1,%q:2}\nend", quoted, h)),
		fmt.Sprintf(`{"type":"function_call_output","output":%q}`, fmt.Sprintf("INFO {%q:1,%q:2} [ok]", quoted, h)),
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, resp, strings.NewReader(`{"input":[`+item+`]}`)))
		require.Equal(t, http.StatusBadRequest, rec.Code)
	}
}

func TestNoSessionNoticesOncePerResultText(t *testing.T) {
	f := setup(t)
	h := quotedPassword(t, f)
	doc := fmt.Sprintf(`{"stdout":%q,"again":%q}`, quoted, quoted)
	result := fmt.Sprintf(`{"type":"function_call_output","output":%q}`, doc)
	_, reply := f.post(exchange{
		path: resp, body: `{"input":[` + result + `,` + result + `]}`, reply: `{"output":[]}`,
	})
	require.Equal(t, 2, strings.Count(reply, "[igy] masked:"))
	require.Equal(t, 2, strings.Count(reply, "[igy] token info: "+h))
}

const quoted = `fake"quoted-pass`

func quotedPassword(t *testing.T, f *fixture) string {
	t.Helper()
	handle, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: quoted})
	require.NoError(t, err)
	return handle
}

func TestEncodedMCPArgumentsMasked(t *testing.T) {
	for _, kind := range []string{"mcp_call", "mcp_approval_request"} {
		for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
			t.Run(kind+"/"+string(mode), func(t *testing.T) {
				f := setup(t)
				handle := quotedPassword(t, f)
				args := fmt.Sprintf(`{"a":%q,"mapping":{%q:"val"}}`, quoted, quoted)
				body := fmt.Sprintf(`{"input":[{"type":%q,"id":"mcp_123","server_label":"fake","name":"probe","arguments":%q}]}`, kind, args)
				sent, _ := f.post(exchange{path: resp, mode: mode, body: body, reply: `{"output":[]}`})
				var request struct {
					Input []struct {
						Arguments string
						Content   json.RawMessage
					}
				}
				require.NoError(t, json.Unmarshal([]byte(sent), &request))
				require.NotEmpty(t, request.Input)
				require.JSONEq(t, fmt.Sprintf(`{"a":%q,"mapping":{%q:"val"}}`, handle, handle), request.Input[0].Arguments)
				require.Empty(t, request.Input[0].Content)
			})
		}
	}
}

// Replay the actual snapshot, not a reconstructed approximation of the
// proxy's assistant notices.
func snapshotItems(t *testing.T, reply string) []json.RawMessage {
	t.Helper()
	if _, data, ok := strings.Cut(reply, "event: response.completed\ndata: "); ok {
		var event struct{ Response json.RawMessage }
		require.NoError(t, json.Unmarshal([]byte(data), &event))
		reply = string(event.Response)
	}
	var r struct{ Output []json.RawMessage }
	require.NoError(t, json.Unmarshal([]byte(reply), &r))
	require.NotEmpty(t, r.Output)
	return r.Output
}

func TestNativeResultReplay(t *testing.T) {
	for _, kind := range []string{"shell_call", "local_shell_call"} {
		for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
			for i := range 2 {
				t.Run(fmt.Sprintf("%s/%s/%d", kind, mode, i), func(t *testing.T) {
					f := setup(t)
					h := quotedPassword(t, f)
					item := fmt.Sprintf(`{"type":"shell_call","id":"sh","call_id":"k","action":{"commands":[%q]}}`, "printf "+h)
					result := `{"type":"shell_call_output","call_id":"k","output":[{"stdout":"ok","stderr":"","outcome":{"type":"exit","exit_code":0}}]}`
					if kind == "local_shell_call" {
						item = fmt.Sprintf(`{"type":"local_shell_call","id":"lsh","call_id":"ls","action":{"type":"exec","env":{},"command":["printf","%%s",%q]}}`, h)
						result = fmt.Sprintf(`{"type":"local_shell_call_output","id":"lsh","output":%q}`, fmt.Sprintf(`{"stdout":%q,"stderr":"","exit_code":0}`, quoted))
					}
					user := fmt.Sprintf(`{"role":"user","content":%q}`, quoted)
					x := exchange{path: resp, mode: mode, body: `{"input":[` + user + `]}`, reply: responsesPair(item, "completed")[i]}
					_, reply := f.post(x)
					items := snapshotItems(t, reply)
					raw, err := json.Marshal(append(append([]json.RawMessage{json.RawMessage(user)}, items...), json.RawMessage(result)))
					require.NoError(t, err)
					x.body = `{"input":` + string(raw) + `}`
					sent, _ := f.post(x)
					var req struct{ Input []json.RawMessage }
					require.NoError(t, json.Unmarshal([]byte(sent), &req))
					require.GreaterOrEqual(t, len(req.Input), 3)
					require.JSONEq(t, item, string(req.Input[1]))
					if kind == "local_shell_call" {
						var output struct{ Output string }
						require.NoError(t, json.Unmarshal(req.Input[2], &output))
						require.JSONEq(t, fmt.Sprintf(`{"stdout":%q,"stderr":"","exit_code":0}`, h), output.Output)
					} else {
						require.JSONEq(t, result, string(req.Input[2]))
					}
					if mode == proxy.Restore {
						require.Len(t, req.Input, 4)
						var notice struct{ Role, Content string }
						require.NoError(t, json.Unmarshal(req.Input[3], &notice))
						require.Equal(t, "user", notice.Role)
						require.Contains(t, notice.Content, "[igy] restored: "+h)
						require.Equal(t, 1, strings.Count(sent, "[igy] restored:"))
					} else {
						require.Len(t, req.Input, 3)
					}
				})
			}
		}
	}
}
