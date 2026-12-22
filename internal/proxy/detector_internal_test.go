package proxy

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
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

// spyHandler is a proxy handler over a fresh vault holding the given
// passwords, with a detector spy in its engine.
type spyHandler struct {
	h     *handler
	v     *vault.Vault
	sent  chan string
	seen  []string
	saved int
	mu    sync.Mutex
}

func newSpyHandler(t *testing.T, mode Mode, saved [][2]string) *spyHandler {
	t.Helper()
	t.Setenv("IGY_HOME", t.TempDir())
	cfg, err := config.Load(t.Context())
	require.NoError(t, err)
	v, err := (vault.Options{}).Create(t.Context(), cfg.Paths.VaultDB, vault.Keys{})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, v.Close()) })
	for _, value := range saved {
		_, err = v.GetOrCreate(t.Context(), vault.Entry{Type: token.Type(value[0]), Value: value[1]})
		require.NoError(t, err)
	}
	s := &spyHandler{v: v, sent: make(chan string, 1), saved: len(saved)}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, readErr := io.ReadAll(r.Body)
		if readErr != nil {
			t.Error(readErr)
		}
		s.sent <- string(data)
		if _, writeErr := io.WriteString(w, `{}`); writeErr != nil {
			t.Error(writeErr)
		}
	}))
	t.Cleanup(up.Close)
	base, err := url.Parse(up.URL)
	require.NoError(t, err)
	cfg.Proxy.AnthropicBaseURL, cfg.Proxy.OpenAIBaseURL = *base, *base
	served, err := New(cfg, v, mode)
	require.NoError(t, err)
	h, ok := served.(*handler)
	require.True(t, ok)
	h.engine = h.engine.WithDetector(func(text string, opts detect.Options) []detect.Finding {
		if !opts.RegisteredOnly {
			s.mu.Lock()
			s.seen = append(s.seen, text)
			s.mu.Unlock()
		}
		return detect.Candidates(text, opts)
	})
	s.h = h
	return s
}

// post sends one request and returns what it produced: the detector inputs
// are those of this request only.
func (s *spyHandler) post(t *testing.T, path, body string) spiedRequest {
	t.Helper()
	s.mu.Lock()
	s.seen = nil
	s.mu.Unlock()
	rec := httptest.NewRecorder()
	s.h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, strings.NewReader(body)))
	out := spiedRequest{code: rec.Code}
	select {
	case out.forwarded = <-s.sent:
	default:
	}
	list, err := s.v.List(t.Context())
	require.NoError(t, err)
	out.entries = len(list) - s.saved
	s.mu.Lock()
	defer s.mu.Unlock()
	out.seen = slices.Clone(s.seen)
	return out
}

// spied sends body once, with the given passwords saved.
func spied(t *testing.T, mode Mode, path string, saved []string, body string) spiedRequest {
	t.Helper()
	values := make([][2]string, len(saved))
	for i, pw := range saved {
		values[i] = [2]string{string(token.PW), pw}
	}
	return newSpyHandler(t, mode, values).post(t, path, body)
}

// Review 17: every place the proxy hands text to a detector keeps the bytes
// of every number token of every JSON layer away from it. Replays the
// generator corpus (escaped, nested, padded, whole saved documents, card
// numbers by trigger names) and the review's cases: escaped whole saved
// documents, saved values overlapping a number's first or last digits or
// its sign, JSON Lines, standalone quoted records and records inside a tool
// result's prose.
func TestNoDetectorSeesNumberTokens(t *testing.T) {
	data, err := os.ReadFile("testdata/document-depth.json")
	require.NoError(t, err)
	var corpus []struct {
		Mode   Mode
		Values [][2]string
		Path   string
		Inputs []string
	}
	require.NoError(t, json.Unmarshal(data, &corpus))
	for i, group := range corpus {
		if !fullSpy && i%8 != 0 {
			continue
		}
		t.Run(fmt.Sprint("corpus", i), func(t *testing.T) {
			s := newSpyHandler(t, group.Mode, group.Values)
			for _, input := range group.Inputs {
				assertUnseen(t, s.post(t, group.Path, input), input)
			}
		})
	}
	type review struct {
		saved   string
		content string
	}
	for _, c := range []review{
		{`["foo",4111111111111111]`, `["[\"foo\",4111111111111111]"]`},
		{`"foo",9`, `["[\"foo\",94111111111111111]"]`},
		{`9,"foo"`, `["[41111111111111119,\"foo\"]"]`},
		{`"foo",-`, `["[\"foo\",-4111111111111111]"]`},
		{`"foo"`, `["[\"foo\",4111111111111111]"]`},
		{"absent,word", "[4111111111111111]\n[2]"},
		{"absent,word", `"[4111111111111111]"`},
		{"absent,word", `"[\"new@example.invalid\",4111111111111111]"`},
	} {
		for _, mode := range []Mode{Restore, MaskOnly} {
			for _, path := range []string{messages, chat, responses} {
				t.Run(fmt.Sprint(mode, path, c.saved, c.content), func(t *testing.T) {
					body := userBody(t, path, c.content)
					assertUnseen(t, newSpyHandler(t, mode, [][2]string{{string(token.PW), c.saved}}).post(t, path, body), body)
				})
			}
		}
	}
	for _, mode := range []Mode{Restore, MaskOnly} {
		t.Run(fmt.Sprint(mode, "tool result prose"), func(t *testing.T) {
			body := `{"model":"fake","messages":[{"role":"assistant","content":[{"type":"tool_use","id":"c","name":"run","input":{}}]},` +
				`{"role":"user","content":[{"type":"tool_result","tool_use_id":"c","content":"INFO {\"n\":4111111111111111} done\n[4111111111111111]"}]}]}`
			got := newSpyHandler(t, mode, nil).post(t, messages, body)
			assertUnseen(t, got, body)
			require.Zero(t, got.entries)
		})
	}
}

// assertUnseen checks that no detector input of one request holds any 8
// consecutive characters of a number token from any JSON layer of that
// request, found by this test's own walk: a splice may take part of a
// number, and the rest must stay unseen too.
func assertUnseen(t *testing.T, got spiedRequest, request string) {
	t.Helper()
	var numbers []string
	layerNumbers(request, &numbers)
	windows := make(map[string]bool)
	for _, n := range numbers {
		for i := 0; i+8 <= len(n); i++ {
			windows[n[i:i+8]] = true
		}
	}
	for _, input := range got.seen {
		for i := 0; i+8 <= len(input); i++ {
			require.False(t, windows[input[i:i+8]], "detector saw %q of a number in %s", input[i:i+8], request)
		}
	}
}

// layerNumbers collects long number literals from text read as a JSON
// document, as JSON Lines or as a quoted record, and from every string
// inside, at any depth.
func layerNumbers(text string, out *[]string) {
	lines := []string{text}
	if !json.Valid([]byte(text)) {
		lines = strings.Split(text, "\n")
	}
	for _, line := range lines {
		d := json.NewDecoder(strings.NewReader(line))
		d.UseNumber()
		var v any
		if d.Decode(&v) == nil {
			valueLiterals(v, out)
		}
	}
	for _, line := range strings.Split(text, "\n") {
		for _, field := range strings.Fields(line) {
			var v any
			d := json.NewDecoder(strings.NewReader(field))
			d.UseNumber()
			if strings.HasPrefix(field, "{") && d.Decode(&v) == nil {
				valueLiterals(v, out)
			}
		}
	}
}

func valueLiterals(v any, out *[]string) {
	switch x := v.(type) {
	case json.Number:
		if len(x) >= 8 {
			*out = append(*out, strings.TrimPrefix(string(x), "-"))
		}
	case string:
		layerNumbers(x, out)
	case []any:
		for _, item := range x {
			valueLiterals(item, out)
		}
	case map[string]any:
		for name, item := range x {
			layerNumbers(name, out)
			valueLiterals(item, out)
		}
	}
}

func jsonString(t *testing.T, s string) string {
	t.Helper()
	quoted, err := quote(s)
	require.NoError(t, err)
	return quoted
}
