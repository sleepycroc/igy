package proxy_test

import (
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/proxy"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

// Review 54-7 R7-1..R7-3: masking another accepted spelling may only change
// the contents of JSON strings; where it would split a number or take a
// string's quotes, in any member a repeated name shadows and in either
// order, the request is refused with nothing sent or written. A near miss
// goes through as sent.
func TestSpellingKeepsDocuments(t *testing.T) {
	spellingCase(t, token.PHONE, []string{"0.1234-5678", "0.12345678"}, func(t *testing.T, f *fixture, x exchange, _ string) {
		shapes := []string{
			`{"v":"[0.123\u00345678]","v":2}` + "\n[2]", `{"v":2,"v":"[0.123\u00345678]"}` + "\n[2]",
			`{"w":"[0.123\u00345678]"}` + "\n[2]", "payload=[S]", `Here is my JSON: {"v":S}`, `payload=["\n",S]`,
		}
		near := make([]string, 0, len(shapes))
		for _, shape := range shapes {
			f.refuses(x, strings.ReplaceAll(shape, "S", "0.12345678"))
			control := strings.ReplaceAll(strings.ReplaceAll(shape, "S", "0.12345679"), `\u0034`, `\u0035`)
			if strings.Contains(shape, `\u`) {
				f.refuses(x, control)
			} else {
				near = append(near, control)
			}
		}
		requireSent(t, near, f.sends(x, near...))
	})
	// Rejected quote-edged additions cannot affect an original.
	spellingCase(t, token.KEY, []string{"fakeMarker"}, func(t *testing.T, f *fixture, x exchange, h string) {
		for _, added := range []string{`"fakeMarker"`, `"fakeMarker`, `fakeMarker"`} {
			_, err := f.v.Register(t.Context(), vault.Entry{Type: token.KEY, Value: added})
			require.ErrorIs(t, err, vault.ErrUnsafeAlias)
			got := f.sends(x, `payload={"v":"fakeMarker"}`, `payload={"fakeMarker":42}`)
			requireSent(t, []string{`payload={"v":"` + h + `"}`, `payload={"` + h + `":42}`}, got)
			near := []string{`payload={"v":"fakeMarkor"}`}
			requireSent(t, near, f.sends(x, near...))
		}
	})
}

// Random added spellings in random JSON layers never reach the provider
// with a document they unparsed or reshaped: each request is refused with
// nothing sent and the vault unchanged, or every document keeps its shape
// and no saved spelling is left in it.
func TestAddedSpellingNeverBreaksDocuments(t *testing.T) {
	rng := rand.New(rand.NewPCG(54, 7))
	alphabet := []rune("ab9-.()+[]{}\\%:,")
	cases := corpusSize(240, 24)
	for i := range cases {
		key := "mock" + string(alphabet[rng.IntN(len(alphabet))]) + "7" + string(alphabet[rng.IntN(len(alphabet))]) + "z"
		// The quoted original and eligible unquoted addition share an owner.
		saved := []string{`"` + key + `"`, key}
		content := randomDocument(t, rng, saved[rng.IntN(2)])
		mode := []proxy.Mode{proxy.Restore, proxy.MaskOnly}[i%2]
		path := []string{anth, chat, resp}[i/2%3]
		t.Run(fmt.Sprint(i, mode, path), func(t *testing.T) {
			f := setup(t)
			var handle string
			for _, spelling := range saved {
				got, err := f.v.Register(t.Context(), vault.Entry{Type: token.KEY, Value: spelling})
				require.NoError(t, err)
				require.Contains(t, []string{"", got}, handle)
				handle = got
			}
			sent, refused := f.sendsOrRefuses(exchange{mode: mode, path: path, reply: `{}`}, content)
			if refused {
				return
			}
			got := strings.Split(sent[0], "\n[igy] ")[0]
			require.NotContains(t, got, key, "saved %q content %q", saved, content)
			require.Equal(t, shapes(content), shapes(got), "saved %q content %q sent %q", saved, content, got)
		})
	}
	checkSpellingRecords(t, rng)
}

// R8: even structurally safe encoded edits now require refusal.
func checkSpellingRecords(t *testing.T, rng *rand.Rand) {
	const dotted, spaced = "1.202.555.0175", "1 202 555 0175"
	for i := range corpusSize(96, 12) {
		mode := []proxy.Mode{proxy.Restore, proxy.MaskOnly}[i/4%2]
		x := exchange{mode: mode, path: []string{anth, chat, resp}[i/4%3], reply: `{}`}
		name := []string{"form", "collision", "lines", "safe"}[i%4]
		t.Run(fmt.Sprintf("%s-%d", name, i), func(t *testing.T) {
			f := setup(t)
			saved := []string{"0.1234-5678", "0.12345678"}
			if name == "collision" || name == "safe" {
				saved = []string{"1-202-555-0175", dotted, spaced}
			}
			var owner string
			for _, value := range saved {
				h, err := f.v.Register(t.Context(), vault.Entry{Type: token.PHONE, Value: value})
				require.NoError(t, err)
				require.Contains(t, []string{"", h}, owner)
				owner = h
			}
			switch name {
			case "form":
				doc := []string{`[0.12345678, true]`, `[0.12345678,"\n"]`, `{"v":"0.12345678"}`}[i/4%3]
				for range 1 + rng.IntN(2) {
					doc = url.QueryEscape(doc)
				}
				f.refuses(x, "payload="+doc)
			case "collision":
				a, b := dotted, spaced
				if rng.IntN(2) == 0 {
					a, b = b, a
				}
				doc := `{"` + a + `":1,"` + b + `":2}`
				if i/4%2 == 1 {
					doc = url.QueryEscape(doc)
					doc = strings.ReplaceAll(doc, "+", "%20")
				}
				f.refuses(x, "payload="+doc)
			case "lines":
				lines := []string{"0.12345678", "[2]"}
				rng.Shuffle(len(lines), func(i, j int) { lines[i], lines[j] = lines[j], lines[i] })
				f.refuses(x, strings.Join(lines, []string{"\n", "\r\n", "\r"}[i/4%3]))
			case "safe":
				s := strings.Replace(dotted, ".", "%2E", 1+rng.IntN(3))
				f.refuses(x, `["`+s+`"]`)
			}
		})
	}
}

// randomDocument places spelling in one of the JSON layers a request can
// carry: a value, a member name, a serialized document in a string, an
// inline record after prose, or a percent-encoded value.
func randomDocument(t *testing.T, rng *rand.Rand, spelling string) string {
	t.Helper()
	inner := map[string]any{"a": []any{1.5, true, spelling}, "n": 7}
	if rng.IntN(2) == 0 {
		inner = map[string]any{spelling: []any{2, nil}}
	}
	doc := mustJSON(t, inner)
	switch rng.IntN(5) {
	case 0:
		return doc
	case 1:
		return mustJSON(t, map[string]any{"doc": doc, "k": 3})
	case 2:
		return "payload=" + doc
	case 3:
		return mustJSON(t, map[string]any{"q": url.QueryEscape(doc)})
	default:
		return doc + "\n[2]"
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	require.NoError(t, err)
	return string(data)
}

// shapes lists the shape of every JSON document in text, line by line and
// after a "payload=" prefix: nesting, member counts, numbers and literals,
// and the shape of any string that holds a document itself, escaped or
// percent-encoded.
func shapes(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimPrefix(line, "payload=")
		var v any
		dec := json.NewDecoder(strings.NewReader(line))
		dec.UseNumber()
		if dec.Decode(&v) == nil && dec.Decode(new(any)) == io.EOF {
			out = append(out, shapeOf(v))
		} else {
			out = append(out, "-")
		}
	}
	return out
}

func shapeOf(v any) string {
	switch t := v.(type) {
	case map[string]any:
		parts := make([]string, 0, len(t))
		for _, item := range t {
			parts = append(parts, shapeOf(item))
		}
		slices.Sort(parts)
		return "{" + strings.Join(parts, ",") + "}"
	case []any:
		parts := make([]string, len(t))
		for i, item := range t {
			parts[i] = shapeOf(item)
		}
		return "[" + strings.Join(parts, ",") + "]"
	case string:
		if document(t) {
			return "s(" + shapes(t)[0] + ")"
		}
		if unescaped, err := url.QueryUnescape(t); err == nil && strings.Contains(t, "%") && document(unescaped) {
			return "%(" + shapes(unescaped)[0] + ")"
		}
		return "s"
	case json.Number:
		return "n" + string(t)
	default:
		return fmt.Sprint(t)
	}
}

// document reports whether s is one JSON object or array.
func document(s string) bool {
	return (strings.HasPrefix(s, "{") || strings.HasPrefix(s, "[")) && json.Valid([]byte(s))
}

// sendsOrRefuses posts contents and returns the texts the provider got, or
// reports a refusal after checking nothing was sent or written.
func (f *fixture) sendsOrRefuses(x exchange, contents ...string) ([]string, bool) {
	t := f.t
	t.Helper()
	before := vaultState(t, f.cfg.Paths.VaultDB)
	var wire []string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		wire = append(wire, string(data))
		if _, err = io.WriteString(w, x.reply); err != nil {
			t.Error(err)
		}
	}))
	defer up.Close()
	base, err := url.Parse(up.URL)
	require.NoError(t, err)
	cfg := f.cfg
	cfg.Proxy.AnthropicBaseURL, cfg.Proxy.OpenAIBaseURL = *base, *base
	handler, err := proxy.New(cfg, f.v, x.mode)
	require.NoError(t, err)
	rec := httptest.NewRecorder()
	body := userBody(t, x.path, contents...)
	handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, x.path, strings.NewReader(body)))
	if rec.Code == http.StatusBadRequest {
		require.Empty(t, wire)
		require.Equal(t, before, vaultState(t, f.cfg.Paths.VaultDB))
		return nil, true
	}
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Len(t, wire, 1)
	return userTexts(t, x.path, wire[0]), false
}
