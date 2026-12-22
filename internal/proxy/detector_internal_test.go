package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/config"
	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

// Review 15 R15-2: on the text path a structural saved value selects, the
// detectors for new values never see the bytes of a number token; the
// unsaved number is forwarded unchanged and the email beside it is masked.
func TestFallbackDetectorNeverSeesNumbers(t *testing.T) {
	const number = "4111111111111111"
	for _, mode := range []Mode{Restore, MaskOnly} {
		for _, path := range []string{messages, chat, responses} {
			t.Run(string(mode)+path, func(t *testing.T) {
				forwarded, seen := detectedOnce(t, mode, path, `[`+number+`,"new@example.invalid"]`)
				require.Contains(t, forwarded, number)
				require.NotContains(t, forwarded, "new@example.invalid")
				require.NotEmpty(t, seen)
				for _, input := range seen {
					require.NotContains(t, input, number)
				}
			})
		}
	}
}

// detectedOnce sends content once, with the structural password absent,word
// saved, and returns the forwarded body and every text a detector for new
// values was given.
func detectedOnce(t *testing.T, mode Mode, path, content string) (string, []string) {
	t.Helper()
	t.Setenv("IGY_HOME", t.TempDir())
	cfg, err := config.Load(t.Context())
	require.NoError(t, err)
	v, err := (vault.Options{}).Create(t.Context(), cfg.Paths.VaultDB, vault.Keys{})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, v.Close()) })
	_, err = v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: "absent,word"})
	require.NoError(t, err)
	sent := make(chan string, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, readErr := io.ReadAll(r.Body)
		if readErr != nil {
			t.Error(readErr)
		}
		sent <- string(data)
		if _, writeErr := io.WriteString(w, `{}`); writeErr != nil {
			t.Error(writeErr)
		}
	}))
	defer up.Close()
	base, err := url.Parse(up.URL)
	require.NoError(t, err)
	cfg.Proxy.AnthropicBaseURL, cfg.Proxy.OpenAIBaseURL = *base, *base
	served, err := New(cfg, v, mode)
	require.NoError(t, err)
	h, ok := served.(*handler)
	require.True(t, ok)
	var mu sync.Mutex
	var seen []string
	h.engine = h.engine.WithDetector(func(text string, opts detect.Options) []detect.Finding {
		if !opts.RegisteredOnly {
			mu.Lock()
			seen = append(seen, text)
			mu.Unlock()
		}
		return detect.Candidates(text, opts)
	})
	body := `{"model":"fake","messages":[{"role":"user","content":` + jsonString(t, content) + `}]}`
	if path == responses {
		body = `{"model":"fake","input":` + jsonString(t, content) + `}`
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, strings.NewReader(body)))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	mu.Lock()
	defer mu.Unlock()
	return <-sent, slices.Clone(seen)
}

func jsonString(t *testing.T, s string) string {
	t.Helper()
	quoted, err := quote(s)
	require.NoError(t, err)
	return quoted
}
