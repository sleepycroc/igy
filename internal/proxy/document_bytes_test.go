package proxy_test

import (
	"fmt"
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

// Review 9 Z3: saved values made of structure never match the structure of
// a document; only bytes that are data in the request can form a match.
func TestStructureNeverFormsSavedValues(t *testing.T) {
	for _, saved := range []string{`["`, `:"`, `"`, `[`, `{}`, `,`, `]`, ` `, `":`} {
		for _, path := range []string{anth, chat, resp} {
			t.Run(path+saved, func(t *testing.T) {
				f := setup(t)
				_, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: saved})
				require.NoError(t, err)
				for _, doc := range []string{`[42]`, `{"v":42}`, `{"a":{},"n":[1, 2],"s":"x"}`, `[{"k":"v"},[3]]`} {
					require.Equal(t, doc, forwarded(t, f, path, doc))
				}
			})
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

// Found in this round's own pass: a saved value whose stored bytes are a
// JSON escape spelling must not reach the model as those bytes, number
// sibling or not; the member is re-encoded the way the text path does.
func TestEscapeSpelledSavedValueNeverForwarded(t *testing.T) {
	for _, saved := range []string{`fake\u0041Breeze`, `fake\/Breeze`, `fake\nBreeze`} {
		for _, doc := range []string{`{"t":"%s","n":1}`, `{"t":"%s"}`} {
			for _, path := range []string{anth, chat, resp} {
				t.Run(path+saved+doc, func(t *testing.T) {
					f := setup(t)
					_, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: saved})
					require.NoError(t, err)
					require.NotContains(t, forwarded(t, f, path, fmt.Sprintf(doc, saved)), saved)
				})
			}
		}
	}
}
