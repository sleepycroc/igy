package proxy_test

import (
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"math/rand/v2"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/proxy"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

// docGen writes random JSON source: numbers in every spelling, escapes,
// escaped digits, numeric-looking and repeated names, nested serialized
// documents and odd whitespace. Strings never hold anything a detector
// would discover, so with no saved value nothing may change.
type docGen struct{ rng *rand.Rand }

func (g docGen) space() string {
	return []string{"", "", " ", "\t", "\n ", "\r\n"}[g.rng.IntN(6)]
}

func (g docGen) number() string {
	return []string{
		strconv.Itoa(g.rng.IntN(100)), strconv.Itoa(1701011000000 + g.rng.IntN(1000)), "-0", "1.00e+2",
		"2E-03", "-" + strconv.Itoa(g.rng.IntN(99999)) + ".50", "9007199254740993", "4111111111111111",
	}[g.rng.IntN(8)]
}

func (g docGen) text() string {
	var b strings.Builder
	for range g.rng.IntN(4) {
		_, _ = b.WriteString([]string{
			"ab", "x", `\n`, `\t`, `\/`, `\\`, `\"`, `\u0041`, `\u00e9`, `\uD83D\uDE80`,
			`\u0034\u0032`, `\u0030`, " ", "q-r",
		}[g.rng.IntN(14)])
	}
	return `"` + b.String() + `"`
}

func (g docGen) name() string {
	return []string{`"a"`, `"b"`, `"12"`, `"1.5e3"`, `"-7"`, `"\u0061"`, `"x y"`, `"n"`}[g.rng.IntN(8)]
}

func (g docGen) value(depth int) string {
	switch pick := g.rng.IntN(9); {
	case depth > 2 || pick < 3:
		return g.number()
	case pick < 5:
		return g.text()
	case pick == 5:
		return []string{"true", "false", "null"}[g.rng.IntN(3)]
	case pick == 6:
		return strconv.Quote(g.document(depth + 1))
	default:
		return g.document(depth + 1)
	}
}

func (g docGen) document(depth int) string {
	n := 1 + g.rng.IntN(3)
	parts := make([]string, n)
	object := g.rng.IntN(2) == 0
	for i := range parts {
		parts[i] = g.space() + g.value(depth) + g.space()
		if object {
			parts[i] = g.space() + g.name() + g.space() + ":" + parts[i]
		}
	}
	if object {
		return "{" + strings.Join(parts, ",") + "}"
	}
	return "[" + strings.Join(parts, ",") + "]"
}

// (a) With no matching saved value every generated document, serialized or
// native, reaches the provider byte-identical. (b) A saved value made only
// of JSON punctuation changes nothing in a document holding numbers unless
// the request has it as data. A document without numbers keeps f7a8f05's
// text-path result, which golden parity pins.
func TestUnchangedRequestsProperty(t *testing.T) {
	g := docGen{rand.New(rand.NewPCG(49, 10))}
	punctuation := []string{"", "[", `["`, "{}", ",", `"`, `":`, "]"}
	for _, saved := range punctuation {
		for _, path := range []string{anth, chat, resp} {
			docs := g.documentsWithout(saved, 40)
			t.Run(path+saved, func(t *testing.T) {
				f := setup(t)
				if saved != "" {
					_, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: saved})
					require.NoError(t, err)
				}
				for _, doc := range docs {
					require.Equal(t, doc, forwarded(t, f, path, doc))
					if strings.HasPrefix(doc, "{") && jsontext.Value(doc).IsValid() {
						assertNativeUnchanged(t, f, path, doc)
					}
				}
			})
		}
	}
}

// documentsWithout draws n documents; with a saved value, only documents
// holding numbers and not holding the value as data.
func (g docGen) documentsWithout(saved string, n int) []string {
	docs := make([]string, 0, n)
	for len(docs) < n {
		if doc := g.document(0); saved == "" || hasNumber(doc) && !inData(doc, saved) {
			docs = append(docs, doc)
		}
	}
	return docs
}

// inData reports whether s occurs inside any string or name of the
// document, at any nesting depth, raw or decoded. Repeated names count.
func inData(doc, s string) bool {
	d := jsontext.NewDecoder(strings.NewReader(doc), jsontext.AllowDuplicateNames(true))
	for {
		tok, err := d.ReadToken()
		if err != nil {
			return false
		}
		if tok.Kind() != '"' {
			continue
		}
		text := tok.String()
		raw, quoteErr := jsontext.AppendQuote(nil, text)
		if quoteErr != nil || strings.Contains(text, s) || strings.Contains(string(raw[1:len(raw)-1]), s) || inData(text, s) {
			return true
		}
		if strings.ContainsAny(s, `"\`) && strings.Contains(doc, `\`) {
			return true
		}
	}
}

func hasNumber(doc string) bool {
	body := strings.TrimSpace(doc)
	if body == "" || (body[0] != '{' && body[0] != '[') || !json.Valid([]byte(doc)) {
		return false
	}
	var v any
	d := json.NewDecoder(strings.NewReader(doc))
	d.UseNumber()
	if d.Decode(&v) != nil {
		return false
	}
	var walk func(any) bool
	walk = func(v any) bool {
		switch t := v.(type) {
		case json.Number:
			return true
		case string:
			return hasNumber(t)
		case []any:
			for _, item := range t {
				if walk(item) {
					return true
				}
			}
		case map[string]any:
			for _, item := range t {
				if walk(item) {
					return true
				}
			}
		}
		return false
	}
	return walk(v)
}

func assertNativeUnchanged(t *testing.T, f *fixture, path, doc string) {
	t.Helper()
	sent, _ := f.post(exchange{
		path: path, reply: `{}`,
		body: `{"model":"fake","messages":[{"role":"user","content":"hi","meta":` + doc + `}],"input":[{"role":"user","content":"hi","meta":` + doc + `}]}`,
	})
	var want, got any
	d := json.NewDecoder(strings.NewReader(doc))
	d.UseNumber()
	require.NoError(t, d.Decode(&want))
	var wire map[string]any
	d = json.NewDecoder(strings.NewReader(sent))
	d.UseNumber()
	require.NoError(t, d.Decode(&wire))
	got = findObject(wire, "meta")["meta"]
	require.Equal(t, want, got)
}

// (c) Numeric-looking names and escaped digits are text; a spelling
// accepted from text anywhere in the request covers its numbers.
func TestNumericTextProperty(t *testing.T) {
	rng := rand.New(rand.NewPCG(49, 11))
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		for _, path := range []string{anth, chat, resp} {
			for range 4 {
				digits := strconv.Itoa(1000 + rng.IntN(9000))
				var escaped strings.Builder
				for _, c := range digits {
					_, _ = fmt.Fprintf(&escaped, `\u%04x`, c)
				}
				area, line := 200+rng.IntN(800), 1000000+rng.IntN(9000000)
				phone := fmt.Sprintf("1%03d%07d", area, line)
				textFirst := rng.IntN(2) == 0
				t.Run(fmt.Sprint(mode, path, digits, textFirst), func(t *testing.T) {
					f := setup(t)
					pw, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: digits})
					require.NoError(t, err)
					doc := `{"` + digits + `":7,"s":"` + escaped.String() + `","n":` + digits + `}`
					want := `{"` + pw + `":7,"s":"` + pw + `","n":` + strconv.Quote(pw) + `}`
					require.Equal(t, want, forwarded(t, f, path, doc))

					handle, err := f.v.GetOrCreate(t.Context(), vault.Entry{
						Type:  token.PHONE,
						Value: fmt.Sprintf("+1 (%03d) %03d.%04d", area, line/10000, line%10000),
					})
					require.NoError(t, err)
					parts := []string{
						fmt.Sprintf(`{"role":"user","content":"call +1-%03d-%03d-%04d"}`, area, line/10000, line%10000),
						`{"role":"user","content":"{\"p\":` + phone + `}","meta":{"p":` + phone + `}}`,
					}
					if !textFirst {
						parts[0], parts[1] = parts[1], parts[0]
					}
					list := strings.Join(parts, ",")
					sent, _ := f.post(exchange{
						mode: mode, path: path, reply: `{}`,
						body: `{"model":"fake","messages":[` + list + `],"input":[` + list + `]}`,
					})
					require.NotContains(t, sent, phone)
					require.Contains(t, sent, handle)
				})
			}
		}
	}
}
