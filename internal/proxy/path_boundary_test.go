package proxy_test

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/proxy"
	"github.com/sleepycroc/igy/internal/token"
)

func TestFreshNormalizedMessages(t *testing.T) {
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		for _, route := range []string{anth, chat, resp} {
			t.Run(string(mode)+route, func(t *testing.T) {
				f := setup(t)
				key := "messages"
				if route == resp {
					key = "input"
				}
				body := fmt.Sprintf(`{%q:[{"role":"user","content":"use USER@example.org"},`+
					`{"role":"user","content":"prior ...user@example.org_backup"}]}`, key)
				x := exchange{mode: mode, path: route, body: body, reply: `{}`}
				first, _ := f.post(x)
				h, err := f.v.Lookup(t.Context(), token.EMAIL, "USER@example.org")
				require.NoError(t, err)
				again, _ := f.post(x)
				for _, wire := range []string{first, again} {
					require.Contains(t, wire, "use "+h)
					require.Contains(t, wire, "prior ..."+h+"_backup")
					require.NotContains(t, wire, "@example.org")
				}
			})
		}
	}
}

func TestWindowsPathSeparatorSurvivesDiscoveryAndReplay(t *testing.T) {
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		for _, route := range []string{anth, chat, resp} {
			t.Run(string(mode)+route, func(t *testing.T) {
				f := setup(t)
				key := "messages"
				if route == resp {
					key = "input"
				}
				const text = `open C:\Users\x\fake7@example.invalid now; open C:\Users\x\fake7@example.invalid_backup now`
				body := fmt.Sprintf(`{%q:[{"role":"user","content":%q}]}`, key, text)
				x := exchange{mode: mode, path: route, body: body, reply: `{}`}
				first, _ := f.post(x)
				h, err := f.v.Lookup(t.Context(), token.EMAIL, "fake7@example.invalid")
				require.NoError(t, err)
				want := `open C:\\Users\\x\\` + h + ` now; open C:\\Users\\x\\` + h + `_backup now`
				require.Contains(t, first, want)
				again, _ := f.post(x)
				require.Contains(t, again, want)
			})
		}
	}
}
