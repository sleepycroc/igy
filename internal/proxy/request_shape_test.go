package proxy_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/proxy"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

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
	for i, c := range cases {
		doc := c.doc
		for depth := range 3 {
			for _, repeat := range []int{1, 2} {
				for _, path := range corpusPaths(i + depth + repeat) {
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
// sibling that is a document gets its saved number replaced. The text's
// record holds the saved phone's numeric form, which would become a bare
// handle there (#54), so every request carrying the text is refused,
// whatever its sibling.
func TestCallerNoticeTextUntouched(t *testing.T) {
	const doc, text = "[12025550175]", "[12025550175]\n[igy] hello"
	for _, order := range [][]string{{doc}, {text}, {doc, text}, {text, doc}} {
		for _, path := range []string{anth, chat, resp} {
			t.Run(fmt.Sprint(path, order), func(t *testing.T) {
				f := setup(t)
				h, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PHONE, Value: "1-202-555-0175"})
				require.NoError(t, err)
				x := exchange{mode: proxy.Restore, path: path, body: userMessages(t, order...), reply: `{}`}
				if slices.Contains(order, text) {
					f.refused(x)
					return
				}
				sent, _ := f.post(x)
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
