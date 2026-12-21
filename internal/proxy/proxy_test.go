package proxy_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/config"
	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/proxy"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

func TestReplayedHumanNoticesDoNotDuplicateModelNotices(t *testing.T) {
	f := setup(t)
	user := `{"role":"user","content":"` + fake + `"}`
	x := exchange{path: anth, body: `{"messages":[` + user + `]}`, reply: `{"role":"assistant","content":[{"type":"text","text":"keep me"}]}`}
	_, reply := f.post(x)
	x.body = `{"messages":[` + user + `,` + reply + `]}`
	sent, _ := f.post(x)
	require.Contains(t, sent, "keep me")
	require.Equal(t, 1, strings.Count(sent, "[igy] masked:"))
	require.Equal(t, 1, strings.Count(sent, "[igy] token info:"))
}

func TestMetadataUsesSessionNotDevice(t *testing.T) {
	f := setup(t)
	for _, metadata := range []string{`"metadata":{"user_id":"{\"session_id\":\"ID\",\"device_id\":\"same\"}"}`, `"client_metadata":{"session_id":"ID"}`} {
		for i, id := range []string{"first", "first", "second"} {
			value := strings.ReplaceAll(metadata, "ID", id+metadata[1:4])
			x := exchange{path: anth, body: `{` + value + `,"messages":[{"role":"user","content":"` + fake + `"}]}`, reply: `{"content":[]}`}
			_, got := f.post(x)
			require.Equal(t, i != 1, strings.Contains(got, "[igy] masked:"))
		}
	}
}

const (
	fake  = "FAKE-opaque-password"
	email = "fake@example.invalid"
	anth  = "/v1/messages"
	chat  = "/v1/chat/completions"
	resp  = "/v1/responses"
)

type fixture struct {
	t        *testing.T
	e        *engine.Engine
	v        *vault.Vault
	pw, mail string
}

func setup(t *testing.T) *fixture {
	t.Helper()
	t.Setenv("IGY_HOME", t.TempDir())
	cfg, err := config.Load(t.Context())
	require.NoError(t, err)
	v, err := (vault.Options{}).Create(t.Context(), cfg.Paths.VaultDB, vault.Keys{})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, v.Close()) })
	e, err := engine.New(cfg, v)
	require.NoError(t, err)
	pw, err := v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: fake})
	require.NoError(t, err)
	mail, err := v.GetOrCreate(t.Context(), vault.Entry{Type: token.EMAIL, Value: email})
	require.NoError(t, err)
	return &fixture{t, e, v, pw, mail}
}

type exchange struct {
	path, body, reply string
	header            http.Header
	mode              proxy.Mode
}

func (f *fixture) post(x exchange) (string, string) {
	t := f.t
	t.Helper()
	wire := make(chan string, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err != nil || r.Header.Get("Authorization") != "Bearer FAKE" || r.Header.Get("X-Api-Key") != "FAKE" ||
			r.Header.Get("X-Igy-Session") != "" || r.RequestURI != "/base"+x.path+"?beta=true" {
			t.Error("route, headers or request read failed")
		}
		wire <- string(data)
		if strings.HasPrefix(x.reply, "data:") {
			w.Header().Set("Content-Type", "text/event-stream")
		}
		if _, err = io.WriteString(w, x.reply); err != nil {
			t.Error(err)
		}
	}))
	defer up.Close()
	base, err := url.Parse(up.URL + "/base")
	require.NoError(t, err)
	cfg := config.Proxy{}
	if strings.HasPrefix(x.path, anth) {
		cfg.AnthropicBaseURL = *base
	} else {
		cfg.OpenAIBaseURL = *base
	}
	if x.mode == "" {
		x.mode = proxy.Restore
	}
	handler, err := proxy.New(cfg, f.e, x.mode)
	require.NoError(t, err)
	r := httptest.NewRequestWithContext(t.Context(), "POST", x.path+"?beta=true", strings.NewReader(x.body))
	for k, v := range x.header {
		r.Header.Set(k, v[0])
	}
	r.Header.Set("Authorization", "Bearer FAKE")
	r.Header.Set("X-Api-Key", "FAKE")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, r)
	require.Equal(t, 200, rec.Code, rec.Body.String())
	require.Len(t, wire, 1)
	sent := <-wire
	require.NotContains(t, sent, fake)
	require.NotContains(t, sent, email)
	return sent, rec.Body.String()
}

func TestProviderRequestMasking(t *testing.T) {
	f := setup(t)
	for _, x := range []exchange{
		{path: anth, body: `{"system":[{"type":"text","text":"SECRET"}],"messages":[{"role":"user","content":"SECRET"}]}`, reply: `{"content":[]}`},
		{path: chat, body: `{"messages":[{"role":"assistant","tool_calls":[{"function":{"arguments":"{\"cmd\":\"SECRET\"}"}}]},{"role":"tool","content":"SECRET"}]}`, reply: `{"choices":[{"message":{"content":"hi"}}]}`},
		{path: resp, body: `{"instructions":"SECRET","input":[{"type":"function_call_output","output":"SECRET"}]}`, reply: `{"output":[]}`},
		{path: anth + "/count_tokens", body: `{"messages":[{"content":"SECRET"}]}`, reply: `{"input_tokens":6}`},
		{path: "/unknown", body: `["SECRET",{"nested":["SECRET",9007199254740993]}]`, reply: `{"ok":true}`},
	} {
		x.body = strings.ReplaceAll(x.body, "SECRET", fake)
		sent, got := f.post(x)
		require.Contains(t, sent, f.pw)
		if x.path == "/unknown" || x.path == anth+"/count_tokens" {
			require.NotContains(t, sent, engine.ProtocolLine)
			require.Equal(t, x.reply, got)
			continue
		}
		require.Contains(t, sent, engine.ProtocolLine)
		require.Contains(t, got, "[igy] masked:")
		require.NotContains(t, got, fake)
	}
}

func TestModelBoundMemberNames(t *testing.T) {
	for path, body := range map[string]string{
		anth:       `{"messages":[{"role":"assistant","content":[{"type":"tool_use","input":{"mapping":{"SECRET":"v"}}}]}]}`,
		chat:       `{"messages":[{"role":"assistant","tool_calls":[{"function":{"arguments":"{\"mapping\":{\"SECRET\":\"v\"}}"}}]}]}`,
		resp:       `{"input":[{"type":"function_call","arguments":"{\"mapping\":{\"SECRET\":\"v\"}}"}]}`,
		"/unknown": `{"arguments":"{ \"SECRET\": \"v\" }","mapping":{"SECRET":"v"}}`,
	} {
		t.Run(path, func(t *testing.T) {
			f := setup(t)
			sent, _ := f.post(exchange{path: path, body: strings.ReplaceAll(body, "SECRET", fake), reply: `{}`})
			require.Contains(t, sent, f.pw)
			if path == "/unknown" {
				require.JSONEq(t, strings.ReplaceAll(body, "SECRET", f.pw), sent)
			}
		})
	}
}

func TestModelHistoryIsStableAndHumanClaimsUseHarnessIDs(t *testing.T) {
	f := setup(t)
	x := exchange{path: anth, body: `{"system":"base","messages":[{"role":"user","content":"` + fake + `"}]}`, reply: `{"content":[]}`}
	var history string
	for _, row := range []struct {
		key, id string
		count   int
	}{
		{"x-igy-session", "one", 1},
		{"x-igy-session", "one", 0},
		{"x-claude-code-session-id", "two", 1},
		{"x-claude-code-session-id", "two", 0},
		{"session-id", "three", 1},
		{"session-id", "three", 0},
		{"session-id", "", 1},
		{"session-id", "", 1},
	} {
		x.header = http.Header{row.key: {row.id}}
		sent, got := f.post(x)
		if history == "" {
			history = sent
		}
		require.Equal(t, history, sent)
		require.Contains(t, sent, `"system":"`+engine.ProtocolLine+`\nbase"`)
		for _, kind := range []string{"masked:", "token info:"} {
			require.Equal(t, 1, strings.Count(sent, kind))
			require.Equal(t, row.count, strings.Count(got, kind))
		}
	}
}

func TestEachRestoredResultCarriesItsOwnNotice(t *testing.T) {
	f := setup(t)
	pair := `{"role":"assistant","content":[{"type":"tool_use","id":"ID","name":"Bash","input":{"command":"` + fake + `"}}]},
	{"role":"user","content":[{"type":"tool_result","tool_use_id":"ID","content":"done-ID"}]}`
	body := `{"messages":[` + strings.ReplaceAll(pair, "ID", "a") + `,` + strings.ReplaceAll(pair, "ID", "b") + `]}`
	sent, _ := f.post(exchange{path: anth, body: body, reply: `{"content":[]}`})
	for _, id := range []string{"a", "b"} {
		require.Contains(t, sent, `done-`+id+`\n[igy] restored: `+f.pw)
	}
}
