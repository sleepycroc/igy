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
				got := spied(t, mode, path, []string{"absent,word"}, userBody(t, path, `[`+number+`,"new@example.invalid"]`))
				require.Equal(t, http.StatusOK, got.code)
				require.Contains(t, got.forwarded, number)
				require.NotContains(t, got.forwarded, "new@example.invalid")
				got.neverSaw(t, number)
			})
		}
	}
}

func TestPasswordDiscoveryNeverSeesSiblingNumber(t *testing.T) {
	const number = "1700000000123"
	doc := `{"password":"Hazel7Q","n":` + number + `}`
	got := spied(t, MaskOnly, chat, nil, userBody(t, chat, doc))
	got.neverSaw(t, number)
	require.Equal(t, http.StatusOK, got.code)
	require.Contains(t, got.forwarded, number)
	require.NotContains(t, got.forwarded, "Hazel7Q")
	require.Equal(t, 1, got.entries)
}

// The cost contract is one scan of each plain field when discovery changes
// no registrations.
func TestStableRequestScansPlainContentOnce(t *testing.T) {
	const text = "unchanged user content"
	got := spied(t, MaskOnly, messages, []string{"unrelated"}, userBody(t, messages, text))
	require.Equal(t, http.StatusOK, got.code)
	require.Contains(t, got.forwarded, text)
	require.Zero(t, got.entries)
	var scans int
	for _, input := range got.seen {
		if input == text {
			scans++
		}
	}
	require.Equal(t, 1, scans)
}

// Review 16: when the escaped-spelling pass splices a handle into a nested
// document, that document no longer parses, but its numbers stay numbers:
// the detectors never see them, whether the request is forwarded or not.
func TestEscapedFallbackDetectorNeverSeesNumbers(t *testing.T) {
	const number = "4111111111111111"
	for _, mode := range []Mode{Restore, MaskOnly} {
		for _, path := range []string{messages, chat, responses} {
			t.Run(string(mode)+path, func(t *testing.T) {
				got := spied(t, mode, path, []string{`"foo"`}, userBody(t, path, `["[`+number+`,\"foo\"]"]`))
				got.neverSaw(t, number)
				require.NotContains(t, got.forwarded, `"foo"`)
			})
		}
	}
}

// Review 16: indexing a tool call's serialized arguments in restore mode,
// where a member name is itself a document, never detects or registers a
// value from its number.
func TestToolCallIndexingNeverDetectsNumbers(t *testing.T) {
	const number = "4111111111111111"
	args := `{"[` + number + `]":1}`
	bodies := map[string]string{
		messages: `{"model":"fake","messages":[{"role":"assistant","content":[{"type":"tool_use","id":"c","name":"lookup","input":` +
			args + `}]}]}`,
		chat: `{"model":"fake","messages":[{"role":"assistant","tool_calls":[{"id":"c","type":"function",` +
			`"function":{"name":"lookup","arguments":` + jsonString(t, args) + `}}]}]}`,
		responses: `{"model":"fake","input":[{"type":"function_call","name":"lookup","call_id":"c","arguments":` +
			jsonString(t, args) + `}]}`,
	}
	for _, mode := range []Mode{Restore, MaskOnly} {
		for path, body := range bodies {
			t.Run(string(mode)+path, func(t *testing.T) {
				got := spied(t, mode, path, nil, body)
				require.Zero(t, got.entries, "no value may be registered from a number")
				got.neverSaw(t, number)
			})
		}
	}
}

// spiedRequest is what one request through a spied handler produced.
type spiedRequest struct {
	forwarded string
	seen      []string
	code      int
	entries   int
}

func (r spiedRequest) neverSaw(t *testing.T, number string) {
	t.Helper()
	require.NotEmpty(t, r.seen)
	for _, input := range r.seen {
		require.NotContains(t, input, number)
	}
}

func userBody(t *testing.T, path, content string) string {
	t.Helper()
	if path == responses {
		return `{"model":"fake","input":` + jsonString(t, content) + `}`
	}
	return `{"model":"fake","messages":[{"role":"user","content":` + jsonString(t, content) + `}]}`
}

// spied sends body once, with the given passwords saved and a detector spy
// in the engine. It returns the status, the forwarded body if any, every
// text a detector for new values was given and the entries the vault holds
// beyond the saved ones afterwards.
func spied(t *testing.T, mode Mode, path string, saved []string, body string) spiedRequest {
	t.Helper()
	t.Setenv("IGY_HOME", t.TempDir())
	cfg, err := config.Load(t.Context())
	require.NoError(t, err)
	v, err := (vault.Options{}).Create(t.Context(), cfg.Paths.VaultDB, vault.Keys{})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, v.Close()) })
	for _, pw := range saved {
		_, err = v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: pw})
		require.NoError(t, err)
	}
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
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, strings.NewReader(body)))
	out := spiedRequest{code: rec.Code}
	select {
	case out.forwarded = <-sent:
	default:
	}
	list, err := v.List(t.Context())
	require.NoError(t, err)
	out.entries = len(list) - len(saved)
	mu.Lock()
	defer mu.Unlock()
	out.seen = slices.Clone(seen)
	return out
}

func jsonString(t *testing.T, s string) string {
	t.Helper()
	quoted, err := quote(s)
	require.NoError(t, err)
	return quoted
}
