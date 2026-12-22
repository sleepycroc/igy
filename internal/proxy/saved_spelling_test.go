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

func TestEverySavedSpellingInStrings(t *testing.T) {
	bodies := map[string]string{
		anth: `{"model":"fake","max_tokens":64,"messages":[{"role":"user","content":%s}]}`,
		chat: `{"model":"fake","messages":[{"role":"user","content":%s}]}`,
		resp: `{"model":"fake","input":[{"role":"user","content":%s}]}`,
	}
	for _, tc := range []struct {
		name, content, leak, masked string
		saved                       []string
	}{
		{"added digits", "call 12025550175 today", "12025550175", "call H today", []string{"1-202-555-0175", "12025550175"}},
		{"added dots", "call 1.202.555.0175", "1.202.555.0175", "call H", []string{"1-202-555-0175", "1.202.555.0175"}},
		{"dashed only", "call 12025550175 today", "12025550175", "call H today", []string{"1-202-555-0175"}},
		// A record whose saved number would become a bare handle is refused.
		{"dashed only record", "[12025550175]\n[2]", "12025550175", "", []string{"1-202-555-0175"}},
		{"document", `[12025550175,"12025550175"]`, "12025550175", `["H","H"]`, []string{"1-202-555-0175", "12025550175"}},
		{"korean digits", "tel 821012345678", "821012345678", "tel H", []string{"010-1234-5678", "+82 10-1234-5678"}},
	} {
		for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
			for path, body := range bodies {
				t.Run(tc.name+"/"+string(mode)+path, func(t *testing.T) {
					f := setup(t)
					var handle string
					for _, spelling := range tc.saved {
						got, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PHONE, Value: spelling})
						require.NoError(t, err)
						require.Contains(t, []string{"", got}, handle)
						handle = got
					}
					content, err := json.Marshal(tc.content)
					require.NoError(t, err)
					x := exchange{mode: mode, path: path, body: fmt.Sprintf(body, content), reply: `{}`}
					if tc.masked == "" {
						f.refused(x)
						return
					}
					sent, _ := f.post(x)
					require.NotContains(t, sent, tc.leak)
					want, err := json.Marshal(strings.ReplaceAll(tc.masked, "H", handle))
					require.NoError(t, err)
					notice := `\n[igy] masked: phone in model-bound text`
					require.Contains(t, sent, `"content":`+strings.TrimSuffix(string(want), `"`)+notice)
				})
			}
		}
	}
}

func TestUnsavedSpellingStaysInStrings(t *testing.T) {
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		f := setup(t)
		for _, spelling := range []string{"1-202-555-0175", "12025550175"} {
			_, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PHONE, Value: spelling})
			require.NoError(t, err)
		}
		const content = `"call 12025550176, 2025550175 or 1-202-555-0176"`
		sent, _ := f.post(exchange{
			mode: mode, path: chat, reply: `{}`,
			body: `{"model":"fake","messages":[{"role":"user","content":` + content + `}]}`,
		})
		require.Contains(t, sent, `"content":`+content)
	}
}
