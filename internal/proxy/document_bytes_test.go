package proxy_test

import (
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/proxy"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

// Review 9 Z1: a member name is text, even beside a number or shaped like
// one; a top-level control keeps its number but not a saved name.
func TestMemberNamesKeepTextMasking(t *testing.T) {
	for _, path := range []string{anth, chat, resp} {
		t.Run(path, func(t *testing.T) {
			f := setup(t)
			h, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: "fakeBreeze"})
			require.NoError(t, err)
			body := `{"model":"fake","messages":[{"role":"user","content":"hi"}],"input":"hi","x_fakeBreeze":11}`
			sent, _ := f.post(exchange{path: path, body: body, reply: `{}`})
			require.NotContains(t, sent, "fakeBreeze")
			require.Contains(t, sent, `"x_`+h+`":11`)
			require.Equal(t, `{"x_`+h+`":11}`, forwarded(t, f, path, `{"x_fakeBreeze":11}`))
			_, err = f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: "82376149"})
			require.NoError(t, err)
			f.refused(exchange{mode: proxy.Restore, path: path, body: `{"model":"fake","messages":[],"input":"hi","[82376149]":11}`})
		})
	}
}

// Review 9 Z2: a spelling accepted from text anywhere in a request counts
// for the numbers of that same request, before or after the text.
func TestSameRequestSpellingCoversNumbers(t *testing.T) {
	for _, textFirst := range []bool{true, false} {
		for _, path := range []string{anth, chat, resp} {
			t.Run(fmt.Sprint(path, textFirst), func(t *testing.T) {
				f := setup(t)
				h, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PHONE, Value: "+1 (202) 555.0175"})
				require.NoError(t, err)
				parts := []string{`{"role":"user","content":"call +1-202-555-0175"}`, `{"role":"user","content":"{\"code\":12025550175}","meta":{"code":12025550175}}`}
				if !textFirst {
					parts[0], parts[1] = parts[1], parts[0]
				}
				body := `{"model":"fake","messages":[` + strings.Join(parts, ",") + `],"input":[` + strings.Join(parts, ",") + `]}`
				sent, _ := f.post(exchange{mode: proxy.MaskOnly, path: path, body: body, reply: `{}`})
				require.NotContains(t, sent, "12025550175")
				require.Contains(t, sent, `\"code\":\"`+h+`\"`)
			})
		}
	}
}

// Review 9 Z3 and review 10 R10-3: a saved value made only of structure
// never forms from bytes igy writes and never causes a replacement. A
// document without it is forwarded unchanged; one holding it at any layer
// gets f7a8f05's outcome, here a refusal.
func TestStructureNeverFormsSavedValues(t *testing.T) {
	docs := []string{
		`[42]`, `{"v":42}`, `{"a":{},"n":[1, 2],"s":"x"}`, `[{"k":"v"},[3]]`, `[42,""]`, `{"":42}`,
		`{"v":"[42,\"\"]"}`,
	}
	for _, saved := range []string{`["`, `:"`, `"`, `[`, `{}`, `,`, `]`, ` `, `":`, `""`} {
		for _, path := range []string{anth, chat, resp} {
			t.Run(path+saved, func(t *testing.T) {
				f := setup(t)
				_, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: saved})
				require.NoError(t, err)
				for _, doc := range docs {
					if !inLayers(doc, saved) {
						require.Equal(t, doc, forwarded(t, f, path, doc))
						continue
					}
					body, marshalErr := json.Marshal(map[string]any{"model": "fake", "input": doc, "messages": []any{
						map[string]any{"role": "user", "content": doc},
					}})
					require.NoError(t, marshalErr)
					f.refused(exchange{mode: proxy.Restore, path: path, body: string(body)})
				}
			})
		}
	}
}

// inLayers reports whether s occurs in a document's source or in the source
// of any document serialized inside it.
func inLayers(doc, s string) bool {
	if strings.Contains(doc, s) {
		return true
	}
	d := jsontext.NewDecoder(strings.NewReader(doc), jsontext.AllowDuplicateNames(true))
	for {
		tok, err := d.ReadToken()
		if err != nil {
			return false
		}
		if tok.Kind() == jsontext.KindString && inLayers(tok.String(), s) {
			return true
		}
	}
}

// Review 9 Z4: unchanged numbers, strings, names and escapes keep their
// exact bytes; only a changed span is rewritten.
func TestUnchangedDocumentBytes(t *testing.T) {
	docs := []string{
		`{"d":"[\u0034\u0032]"}`, `{"e":1.00e+2,"f":-0,"g":2E+03}`, `{"\u0061":"\u0041\/","n":5}`,
		`{"stdout":"{\"x\":\"\\u0034\",\"n\":[1.50]}","n":7}`, `[ 1 ,	2 ]`,
	}
	for _, path := range []string{anth, chat, resp} {
		t.Run(path, func(t *testing.T) {
			f := setup(t)
			for _, doc := range docs {
				require.Equal(t, doc, forwarded(t, f, path, doc))
			}
			h, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: "42"})
			require.NoError(t, err)
			require.Equal(t, `{"a":"\u0041\/","n":"`+h+`","m":43}`, forwarded(t, f, path, `{"a":"\u0041\/","n":42,"m":43}`))
			require.Equal(t, `{"d":"[\"`+h+`\",\u0034\u0033]"}`, forwarded(t, f, path, `{"d":"[\u0034\u0032,\u0034\u0033]"}`))
		})
	}
}

// Round 10's own pass and review 10 R10-1: a saved value whose stored bytes
// are a JSON escape spelling never reaches the model as those bytes, at any
// nesting depth, as a value or a name, number sibling or not.
func TestEscapeSpelledSavedValueNeverForwarded(t *testing.T) {
	for _, saved := range []string{`fake\u0041Breeze`, `fake\/Breeze`, `fake\nBreeze`} {
		for _, inner := range []string{`{"t":"%s","n":1}`, `{"t":"%s"}`, `[1,"%s"]`, `{"%s":1}`} {
			doc := fmt.Sprintf(inner, saved)
			for depth := 1; depth <= 4; depth++ {
				for _, path := range []string{anth, chat, resp} {
					t.Run(fmt.Sprint(path, saved, inner, depth), func(t *testing.T) {
						f := setup(t)
						_, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: saved})
						require.NoError(t, err)
						require.False(t, inLayers(forwarded(t, f, path, doc), saved))
					})
				}
				quoted, err := jsontext.AppendQuote(nil, doc)
				require.NoError(t, err)
				doc = `{"v":` + string(quoted) + `}`
			}
		}
	}
	t.Run("saved escaped digits one layer up", func(t *testing.T) {
		f := setup(t)
		_, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: `\u0034\u0032`})
		require.NoError(t, err)
		var got struct{ V string }
		sent := forwarded(t, f, resp, `{"v":"[\u0034\u0032]"}`)
		require.NoError(t, json.Unmarshal([]byte(sent), &got))
		require.Equal(t, "[42]", got.V)
		require.False(t, inLayers(sent, `\u0034\u0032`))
	})
}

// Review 10 R10-2: masking never makes two distinct names of one object
// equal, at any depth or in pass 2; the request is refused as f7a8f05 does.
// Names the caller already repeated stay as sent.
func TestMaskingNeverMergesNames(t *testing.T) {
	cases := []struct{ saved, doc string }{
		{"fakeBreeze", `{"v": "{\"fakeBreeze\": 1, \"%66akeBreeze\": 2}"}`},
		{"fakeBreeze", `{"a":"{\"v\":\"{\\\"fakeBreeze\\\":1,\\\"%66akeBreeze\\\":2}\"}"}`},
		{"42", `{"[42]":1,"[\"42\"]":2}`},
		{"42", `{"v":"{\"[42]\":1,\"[\\\"42\\\"]\":2}"}`},
	}
	for _, c := range cases {
		for _, path := range []string{anth, chat, resp} {
			t.Run(path+c.doc, func(t *testing.T) {
				f := setup(t)
				_, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: c.saved})
				require.NoError(t, err)
				body, err := json.Marshal(map[string]any{"model": "fake", "input": c.doc, "messages": []any{
					map[string]any{"role": "user", "content": c.doc},
				}})
				require.NoError(t, err)
				f.refused(exchange{mode: proxy.Restore, path: path, body: string(body)})
			})
		}
	}
	f := setup(t)
	h, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: "fakeBreeze"})
	require.NoError(t, err)
	require.Equal(t, `{"`+h+`":1,"`+h+`":2,"n":3}`, forwarded(t, f, resp, `{"fakeBreeze":1,"fakeBreeze":2,"n":3}`))
}

// Review 11 R11-1: strings of one request that mask to the same text are
// each checked against their own source, in either order and at any depth.
// Distinct names made equal in one of them refuse the request, even beside
// a sibling whose names the caller already repeated.
func TestSiblingDocumentsKeepOwnShape(t *testing.T) {
	merged, repeated := `{"fakeBreeze":1,"%66akeBreeze":2}`, `{"fakeBreeze":1,"fakeBreeze":2}`
	for depth := range 3 {
		for _, order := range [][2]string{{merged, repeated}, {repeated, merged}} {
			for _, path := range []string{anth, chat, resp} {
				t.Run(fmt.Sprint(path, depth, order[0]), func(t *testing.T) {
					f := setup(t)
					_, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: "fakeBreeze"})
					require.NoError(t, err)
					messages := []any{
						map[string]any{"role": "user", "content": order[0]},
						map[string]any{"role": "user", "content": order[1]},
					}
					body, err := json.Marshal(map[string]any{"model": "fake", "messages": messages, "input": messages})
					require.NoError(t, err)
					f.refused(exchange{mode: proxy.Restore, path: path, body: string(body)})
				})
			}
		}
		merged, repeated = "["+jsonQuote(merged)+"]", "["+jsonQuote(repeated)+"]"
	}
}

// Review 12 R12-1: masking may not split one member from another while
// merging two others, even when the count of distinct names stays the
// same; the request is refused, as f7a8f05 refuses it, at any depth and
// with the document sent once or twice.
func TestSplitAndMergeRefused(t *testing.T) {
	cases := []struct {
		doc   string
		saved []string
	}{
		{`{"\u0066akeBreeze":1,"fakeBreeze":{"ok":true},"\"fakeBreeze\"":3}`, []string{`"fakeBreeze"`}},
		{`{"fakeBreeze":1,"\u0066akeBreeze":{"ok":true},"%66akeBreeze":3}`, []string{`"fakeBreeze"`, "fakeBreeze"}},
		{`{"4\u0032":1,"42":{"ok":true},"\"42\"":3}`, []string{`"42"`}},
	}
	for _, c := range cases {
		doc := c.doc
		for depth := range 3 {
			for _, repeat := range []int{1, 2} {
				for _, path := range []string{anth, chat, resp} {
					t.Run(fmt.Sprint(path, depth, repeat, c.doc), func(t *testing.T) {
						f := setup(t)
						for _, saved := range c.saved {
							_, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: saved})
							require.NoError(t, err)
						}
						f.refused(exchange{mode: proxy.Restore, path: path, body: userMessages(t, slices.Repeat([]string{doc}, repeat)...)})
					})
				}
			}
			doc = "[" + jsonQuote(doc) + "]"
		}
	}
}

// Review 12 R12-2: text that arrived in the request is never treated as a
// document with igy notices, however much it looks like one; only the
// sibling that is a document gets its saved number replaced.
func TestCallerNoticeTextUntouched(t *testing.T) {
	const doc, text = "[12025550175]", "[12025550175]\n[igy] hello"
	for _, order := range [][]string{{text}, {doc, text}, {text, doc}} {
		for _, path := range []string{anth, chat, resp} {
			t.Run(fmt.Sprint(path, order), func(t *testing.T) {
				f := setup(t)
				h, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PHONE, Value: "1-202-555-0175"})
				require.NoError(t, err)
				sent, _ := f.post(exchange{path: path, body: userMessages(t, order...), reply: `{}`})
				want := make([]string, len(order))
				for i, s := range order {
					want[i] = s
					if s == doc {
						want[i] = `["` + h + `"]`
					}
				}
				require.Equal(t, want, userContents(t, sent))
			})
		}
	}
}

func userMessages(t *testing.T, contents ...string) string {
	t.Helper()
	messages := make([]any, len(contents))
	for i, c := range contents {
		messages[i] = map[string]any{"role": "user", "content": c}
	}
	body, err := json.Marshal(map[string]any{"model": "fake", "messages": messages, "input": messages})
	require.NoError(t, err)
	return string(body)
}

// userContents lists the user message texts the provider received.
func userContents(t *testing.T, sent string) []string {
	t.Helper()
	var wire struct {
		Messages, Input []struct{ Role, Content string }
	}
	require.NoError(t, json.Unmarshal([]byte(sent), &wire))
	var out []string
	for _, m := range wire.Messages {
		if m.Role == "user" {
			out = append(out, m.Content)
		}
	}
	return out
}
