package proxy_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/proxy"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

// Review 14 R14-2: whitespace around a whole saved value shaped like a
// document is the caller's: the value becomes its handle and the whitespace
// stays, as on f7a8f05.
func TestWhitespaceAroundWholeSavedValue(t *testing.T) {
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		for _, path := range []string{anth, chat, resp} {
			t.Run(fmt.Sprint(mode, path), func(t *testing.T) {
				f := setup(t)
				h, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: "[42]"})
				require.NoError(t, err)
				for content, want := range map[string]string{
					" [42]":         " " + h,
					"[42]\n":        h + "\n",
					"\t [42] ":      "\t " + h + " ",
					`[" [42] ",7]`:  `[" ` + h + ` ",7]`,
					`{" [42]\n":1}`: `{" ` + h + `\n":1}`,
				} {
					sent, _ := f.post(exchange{mode: mode, path: path, body: userMessages(t, content), reply: `{}`})
					got := userContents(t, sent)
					require.Len(t, got, 1, content)
					require.True(t, got[0] == want || strings.HasPrefix(got[0], want+"\n[igy] "), "%q -> %q", content, got[0])
				}
			})
		}
	}
}

// Review 15 R15-1: a saved value whose own bytes start or end with
// whitespace is masked whole, as on f7a8f05, and only the caller's
// whitespace outside it survives.
func TestSavedValueWithItsOwnWhitespace(t *testing.T) {
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		for _, path := range []string{anth, chat, resp} {
			for _, value := range []string{" [42]", "[42] ", " [42] ", "\t[42]\n", " {\"a\":1}"} {
				t.Run(fmt.Sprintf("%s%s%q", mode, path, value), func(t *testing.T) {
					f := setup(t)
					h, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: value})
					require.NoError(t, err)
					quoted, err := json.Marshal(value)
					require.NoError(t, err)
					for content, want := range map[string]string{
						value:                        h,
						" " + value:                  " " + h,
						"[" + string(quoted) + ",7]": `["` + h + `",7]`,
						"{" + string(quoted) + ":1}": `{"` + h + `":1}`,
					} {
						sent, _ := f.post(exchange{mode: mode, path: path, body: userMessages(t, content), reply: `{}`})
						got := userContents(t, sent)
						require.Len(t, got, 1, content)
						require.True(t, got[0] == want || strings.HasPrefix(got[0], want+"\n[igy] "), "%q -> %q", content, got[0])
					}
				})
			}
		}
	}
}
