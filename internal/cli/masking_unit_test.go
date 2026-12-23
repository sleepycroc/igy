package cli_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/config"
	"github.com/sleepycroc/igy/internal/proxy"
	"github.com/sleepycroc/igy/internal/vault"
)

func importPasswordEmail(t *testing.T) string {
	t.Helper()
	initialize(t)
	path := filepath.Join(t.TempDir(), ".env")
	require.NoError(t, os.WriteFile(path, []byte("DB_PASSWORD=user@example.org\nEMAIL=user@example.org\n"), 0o600))
	lines := strings.Split(success(t, "", "import", path), "\n")
	require.Len(t, lines, 2)
	handle := strings.TrimPrefix(lines[0], "DB_PASSWORD -> ")
	require.True(t, strings.HasPrefix(handle, "⟦PW:"))
	require.Equal(t, "EMAIL -> "+handle, lines[1])
	return handle
}

func TestMixedIdentityHookMasksWholePayload(t *testing.T) {
	for _, seed := range []string{"PW+EMAIL", "NAME+EMAIL", "NAME", "new"} {
		t.Run(seed, func(t *testing.T) {
			var h, prefix string
			switch seed {
			case "PW+EMAIL":
				h = importPasswordEmail(t)
			case "NAME", "NAME+EMAIL":
				initialize(t)
				h = success(t, "user@example.org", "add", "--type", "NAME")
				if seed == "NAME+EMAIL" {
					require.Equal(t, h, success(t, "user@example.org", "add", "--type", "EMAIL"))
				}
			case "new":
				initialize(t)
				prefix = "use user@example.org; "
			}
			input := prefix + "prior ...USER@example.org_backup; use USER@example.org; see ...USER@example.org"
			raw := fmt.Sprintf(`{"sessionId":"abc","event":{"type":"input","text":%q}}`, input)
			var reply struct{ Action, Text string }
			require.NoError(t, json.Unmarshal([]byte(success(t, raw, "hook", "omo", "input")), &reply))
			require.Equal(t, "transform", reply.Action)
			v := opened(t)
			rows, err := v.List(t.Context())
			require.NoError(t, err)
			require.Len(t, rows, 1)
			if h == "" {
				h = rows[0].Token
			}
			require.Equal(t, strings.NewReplacer("user@example.org", h, "USER@example.org", h).Replace(input), reply.Text)
		})
	}
}

func TestImportedPasswordEmailHasOneProxyOwner(t *testing.T) {
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		for _, path := range []string{"/v1/messages", "/v1/chat/completions", "/v1/responses"} {
			t.Run(string(mode)+path, func(t *testing.T) {
				h := importPasswordEmail(t)
				v := opened(t)
				wire := make(chan string, 1)
				up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					body, err := io.ReadAll(r.Body)
					if err != nil {
						t.Error(err)
					}
					wire <- string(body)
					if _, err = io.WriteString(w, `{}`); err != nil {
						t.Error(err)
					}
				}))
				defer up.Close()
				cfg, err := config.Load(t.Context())
				require.NoError(t, err)
				base, err := url.Parse(up.URL)
				require.NoError(t, err)
				cfg.Proxy.AnthropicBaseURL, cfg.Proxy.OpenAIBaseURL = *base, *base
				handler, err := proxy.New(cfg, v, mode)
				require.NoError(t, err)
				key := "messages"
				if path == "/v1/responses" {
					key = "input"
				}
				for _, text := range []string{"use USER@example.org; ...USER@example.org_backup; original user@example.org", "...USER@example.org_backup"} {
					body := fmt.Sprintf(`{%q:[{"role":"user","content":%q}]}`, key, text)
					rec := httptest.NewRecorder()
					handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), "POST", path, strings.NewReader(body)))
					require.Equal(t, http.StatusOK, rec.Code)
					require.Len(t, wire, 1)
					sent := <-wire
					require.NotContains(t, sent, "@example.org")
					require.Contains(t, sent, strings.NewReplacer("user@example.org", h, "USER@example.org", h).Replace(text))
				}
				rows, err := v.List(t.Context())
				require.NoError(t, err)
				require.Len(t, rows, 1)
				stored, err := v.Resolve(t.Context(), h)
				require.NoError(t, err)
				require.Equal(t, vault.Result{Status: vault.Live, Value: "user@example.org"}, stored)
			})
		}
	}
}

func TestMixedIdentityAmbiguousOriginalsKeepExactOwners(t *testing.T) {
	initialize(t)
	a := success(t, "user@example.org", "add", "--type", "NAME")
	b := success(t, "USER@example.org", "add", "--type", "PW")
	require.NotEqual(t, a, b)
	// Neither original has claimed EMAIL. Their strict EMAIL forms tie.
	const raw = `{"sessionId":"abc","event":{"type":"input","text":"User@example.org; user@example.org; USER@example.org"}}`
	for range 2 {
		var reply struct{ Text string }
		require.NoError(t, json.Unmarshal([]byte(success(t, raw, "hook", "omo", "input")), &reply))
		require.Equal(t, min(a, b)+"; "+a+"; "+b, reply.Text)
	}
	rows, err := opened(t).List(t.Context())
	require.NoError(t, err)
	require.Len(t, rows, 2)
}
