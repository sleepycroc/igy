package proxy_test

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/proxy"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

func TestDetectedAliasMaskedThroughoutRequestAndReplay(t *testing.T) {
	for _, tc := range []struct {
		kind             token.Type
		stored, detected string
	}{
		{token.EMAIL, "user@example.org", "USER@example.org"},
		{token.PHONE, "+82 10 1234 5678", "010-1234-5678"},
		{token.CARD, "4111 1111 1111 1111", "4111-1111-1111-1111"},
		{token.RRN, "900101-1234567", "900101 1234567"},
	} {
		for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
			for _, path := range []string{anth, chat, resp} {
				t.Run(string(tc.kind)+"/"+string(mode)+path, func(t *testing.T) {
					f := setup(t)
					h, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: tc.kind, Value: tc.stored})
					require.NoError(t, err)
					key := "messages"
					if path == resp {
						key = "input"
					}
					post := func(messages string) string {
						body := fmt.Sprintf(`{%q:[%s]}`, key, messages)
						sent, _ := f.post(exchange{path: path, mode: mode, body: body, reply: `{}`})
						assert.NotContains(t, sent, tc.detected)
						assert.NotContains(t, sent, tc.stored)
						return sent
					}
					// The earlier field and the second occurrence lack a detector boundary.
					first := fmt.Sprintf(`{"role":"user","content":"prior %s_backup"}`, tc.detected)
					next := fmt.Sprintf(`{"role":"user","content":"use %s; see ...%s_backup; original %s"}`,
						tc.detected, tc.detected, tc.stored)
					sent := post(first + "," + next)
					assert.Contains(t, sent, "prior "+h+"_backup")
					assert.Contains(t, sent, "use "+h+"; see ..."+h+"_backup; original "+h)
					assert.Contains(t, post(first), "prior "+h+"_backup")
				})
			}
		}
	}
}
