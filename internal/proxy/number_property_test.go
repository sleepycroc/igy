package proxy_test

import (
	"encoding/json"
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

// Exercise the native walk and serialized documents, nested once more in a
// string member. Only complete saved numbers become quoted handles; string
// members with brackets, braces, percent and escape spellings, unrelated
// numbers and the document's whitespace stay byte-identical.
func TestNumericHistoryProperty(t *testing.T) {
	rng := rand.New(rand.NewPCG(49, 52))
	fillers := []string{`"x[]y"`, `"{}"`, `"%25%5B"`, `"a\"b"`, `"\u005b\\"`, `"\uD83D\uDE80"`}
	spaces := []string{" ", "\t", "\n", "\r\n", "\r", ""}
	for k, kind := range []token.Type{token.KEY, token.PW, token.PHONE, token.EMAIL, token.RRN, token.CARD, token.NAME} {
		for m, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
			for p, path := range []string{anth, chat, resp} {
				digits := strconv.Itoa(10000000 + rng.IntN(90000000))
				control := fmt.Sprintf("%d.00e-%d", 1701011000000+rng.IntN(99999), 1+rng.IntN(9))
				space := spaces[rng.IntN(len(spaces))]
				filler := fillers[rng.IntN(len(fillers))]
				root := fieldName(rng)
				// The default run keeps one mode and API pair per kind, rotating.
				if !fullCorpus && m*3+p != k%6 {
					continue
				}
				t.Run(string(kind)+"/"+string(mode)+path, func(t *testing.T) {
					f := setup(t)
					handle, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: kind, Value: digits})
					require.NoError(t, err)
					before, err := f.v.List(t.Context())
					require.NoError(t, err)
					quoted := strconv.Quote(handle)
					doc := func(saved string) string {
						return `{"a":[[],` + space + saved + space + `,` + control + `,9007199254740993,` + digits + `.00e+2,` + filler + `],"b":{}` + space + `,"c":true}`
					}
					inner, want := doc(digits), doc(quoted)
					data := fmt.Sprintf(`{"bare":%s,"quoted":%q,"id":9007199254740993,"doc":%q,"nested":%q}`,
						digits, digits, inner, fmt.Sprintf(`{"stdout":%q}`, inner))
					var body string
					switch path {
					case anth:
						body = `{"messages":[{"role":"assistant","content":[{"type":"tool_use","input":` + data + `}]}]}`
					case chat:
						body = `{"messages":[{"role":"tool","content":"ok","meta":` + data + `}]}`
					case resp:
						body = `{"input":[{"type":"function_call_output","output":"ok","meta":` + data + `}]}`
					}
					sent, _ := f.post(exchange{mode: mode, path: path, body: body, reply: `{}`})
					var wire map[string]any
					require.NoError(t, json.Unmarshal([]byte(sent), &wire))
					got := findObject(wire, "nested")
					require.NotNil(t, got)
					require.Equal(t, handle, got["bare"])
					require.Equal(t, handle, got["quoted"])
					require.Equal(t, want, got["doc"])
					nestedText, ok := got["nested"].(string)
					require.True(t, ok)
					var nested map[string]string
					require.NoError(t, json.Unmarshal([]byte(nestedText), &nested))
					require.Equal(t, map[string]string{"stdout": want}, nested)
					require.Equal(t, 3, strings.Count(sent, "9007199254740993"))

					// A root control is never rewritten: equal to a saved value it
					// refuses the request, otherwise it passes unchanged.
					controls := `{"model":"fake","messages":[{"role":"user","content":"hi"}],"input":"hi","` + root + `":%s}`
					refusal := f.refused(exchange{mode: mode, path: path, body: fmt.Sprintf(controls, digits)})
					require.Contains(t, refusal, "Field "+root+" holds a saved value")
					sent, _ = f.post(exchange{mode: mode, path: path, body: fmt.Sprintf(controls, digits+"1"), reply: `{}`})
					require.Contains(t, sent, `"`+root+`":`+digits+"1")
					after, err := f.v.List(t.Context())
					require.NoError(t, err)
					require.Equal(t, before, after)
				})
			}
		}
	}
}

// A number beside a string never changes the string's treatment: saved
// passwords in escape spellings are masked exactly as in the same document
// without the number, in objects, arrays and nested serialized output.
func TestMixedDocumentProperty(t *testing.T) {
	rng := rand.New(rand.NewPCG(49, 8))
	separators := []string{`\n`, `\t`, `\u0041`, `/`, `\/`, `\\`, `"`, `\"`}
	shapes := []struct{ with, without string }{
		{`{"text":%s,"i":%s}`, `{"text":%s}`},
		{`[%s,%s]`, `[%s]`},
		{`{"i":[%[2]s],"text":%[1]s}`, `{"i":[],"text":%[1]s}`},
	}
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		for _, path := range []string{anth, chat, resp} {
			for range 4 {
				saved := "fake" + separators[rng.IntN(len(separators))] + "Breeze" + strconv.Itoa(rng.IntN(100000))
				shape := shapes[rng.IntN(len(shapes))]
				number := strconv.Itoa(rng.IntN(1000000)) + ".5e1"
				nested := rng.IntN(2) == 0
				t.Run(string(mode)+path+saved, func(t *testing.T) {
					f := setup(t)
					h, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: saved})
					require.NoError(t, err)
					// The stored bytes go into the JSON source as they are when that is
					// valid, so an escape in them is read as one by the decoder.
					text := `"` + saved + `"`
					if !json.Valid([]byte(text)) {
						text = strconv.Quote(saved)
					}
					wrap := func(doc string) string {
						if nested {
							doc = fmt.Sprintf(`{"stdout":%q}`, doc)
						}
						return doc
					}
					with := forwarded(t, f, path, wrap(fmt.Sprintf(shape.with, text, number)))
					without := forwarded(t, f, path, wrap(fmt.Sprintf(shape.without, text)))
					require.Equal(t, textMember(t, without, nested), textMember(t, with, nested))
					require.Contains(t, with, number)
					if strings.Contains(without, h) {
						require.NotContains(t, with, "Breeze")
					}
				})
			}
		}
	}
}

// textMember decodes the forwarded document and returns its text value.
func textMember(t *testing.T, doc string, nested bool) any {
	t.Helper()
	if nested {
		var outer map[string]string
		require.NoError(t, json.Unmarshal([]byte(doc), &outer))
		doc = outer["stdout"]
	}
	var v any
	require.NoError(t, json.Unmarshal([]byte(doc), &v))
	switch value := v.(type) {
	case map[string]any:
		return value["text"]
	case []any:
		return value[0]
	}
	return nil
}

// Short saved values, several spellings per handle and arbitrarily named
// top-level fields: saved numbers are replaced (or refused at the top
// level) and every other number passes unchanged.
func TestNumberIndexProperty(t *testing.T) {
	rng := rand.New(rand.NewPCG(49, 9))
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		for _, path := range []string{anth, chat, resp} {
			for range 3 {
				short := []string{"0", "1", "42"}[rng.IntN(3)]
				area, line := 200+rng.IntN(800), 1000000+rng.IntN(9000000)
				phone := fmt.Sprintf("1%03d%07d", area, line)
				spellings := []string{
					fmt.Sprintf("+1 (%03d) %03d.%04d", area, line/10000, line%10000),
					fmt.Sprintf("1-%03d-%03d-%04d", area, line/10000, line%10000),
				}
				unrelated := strconv.Itoa(100 + rng.IntN(900))
				field := fieldName(rng)
				t.Run(string(mode)+path+short+phone+field, func(t *testing.T) {
					f := setup(t)
					pw, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: short})
					require.NoError(t, err)
					var number string
					for _, spelling := range spellings {
						number, err = f.v.Register(t.Context(), vault.Entry{Type: token.PHONE, Value: spelling})
						require.NoError(t, err)
					}
					doc := `{"a":[%s,` + unrelated + `,` + unrelated + `0],"p":%s}`
					want := fmt.Sprintf(doc, strconv.Quote(pw), strconv.Quote(number))
					f.refuses(exchange{mode: mode, path: path}, fmt.Sprintf(doc, short, phone))
					native := `{"input":"hi","messages":[],"meta":` + doc + `}`
					sent, _ := f.post(exchange{mode: mode, path: path, body: fmt.Sprintf(native, short, phone), reply: `{}`})
					require.Contains(t, sent, `"meta":`+want)
					body := `{"model":"fake","messages":[{"role":"user","content":"hi"}],"input":"hi","` + field + `":%s}`
					sent, _ = f.post(exchange{mode: mode, path: path, body: fmt.Sprintf(body, unrelated), reply: `{}`})
					require.Contains(t, sent, `"`+field+`":`+unrelated)
					for _, saved := range []string{short, phone} {
						refusal := f.refused(exchange{mode: mode, path: path, body: fmt.Sprintf(body, saved)})
						require.Contains(t, refusal, "Field "+field+" holds a saved value")
					}
				})
			}
		}
	}
}

// fieldName draws a top-level field: a documented control or any other name.
func fieldName(rng *rand.Rand) string {
	documented := []string{"max_tokens", "seed", "top_logprobs", "max_tool_calls", "temperature"}
	if rng.IntN(2) == 0 {
		return documented[rng.IntN(len(documented))]
	}
	name := []byte("x_")
	for range 3 + rng.IntN(6) {
		name = append(name, byte('a'+rng.IntN(26)))
	}
	return string(name)
}

func findObject(v any, key string) map[string]any {
	switch t := v.(type) {
	case map[string]any:
		if _, ok := t[key]; ok {
			return t
		}
		for _, child := range t {
			if found := findObject(child, key); found != nil {
				return found
			}
		}
	case []any:
		for _, child := range t {
			if found := findObject(child, key); found != nil {
				return found
			}
		}
	}
	return nil
}

func TestDiscoveryUsesDecodedStrings(t *testing.T) {
	f := setup(t)
	for _, text := range []string{
		`{"stdout":"new\u0040example.invalid"}`,
		`run "check" for another@example.invalid`,
	} {
		sent, _ := f.post(exchange{
			path: resp, reply: `{}`,
			body: fmt.Sprintf(`{"input":[{"type":"function_call_output","output":%q}]}`, text),
		})
		require.NotContains(t, sent, "example.invalid")
		require.Contains(t, sent, "⟦EMAIL:")
	}
}
