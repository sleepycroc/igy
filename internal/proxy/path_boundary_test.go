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

func TestNestedLogEscapedInitial(t *testing.T) {
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		for _, route := range []string{anth, chat, resp} {
			t.Run(string(mode)+route, func(t *testing.T) {
				f := setup(t)
				h, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.EMAIL, Value: "USER@example.org"})
				require.NoError(t, err)
				wrap := func(s string) string { return fmt.Sprintf(`{"data":%q}`, s) }
				line := "INFO " + wrap(wrap(`{"path":"\u0055SER\u0040example.org_backup"}`))
				field := "messages"
				if route == resp {
					field = "input"
				}
				body := fmt.Sprintf(`{%q:[{"role":"user","content":%q}]}`, field, line)
				for pass := range 2 {
					wire, _ := f.post(exchange{mode: mode, path: route, body: body, reply: `{}`})
					var fields map[string]json.RawMessage
					require.NoError(t, json.Unmarshal([]byte(wire), &fields))
					var messages []struct{ Content string }
					require.NoError(t, json.Unmarshal(fields[field], &messages))
					require.NotEmpty(t, messages)
					got, _, _ := strings.Cut(messages[len(messages)-1].Content, "\n[igy]")
					want := "INFO " + wrap(wrap(`{"path":"`+h+`_backup"}`))
					if got != want {
						t.Errorf("pass %d: got %q, want %q", pass, got, want)
					}
				}
			})
		}
	}
}

func TestEscapedOriginalPathOnFirstDeliveryAndReplay(t *testing.T) {
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		for _, route := range []string{anth, chat, resp} {
			t.Run(string(mode)+route, func(t *testing.T) {
				f := setup(t)
				key := "messages"
				if route == resp {
					key = "input"
				}
				const path = `open C:\Users\x\USER\u0040example.org_backup now`
				body := fmt.Sprintf(`{%q:[{"role":"user","content":"folder C:\\src"},`+
					`{"role":"user","content":"use USER@example.org"},{"role":"user","content":%q}]}`, key, path)
				x := exchange{mode: mode, path: route, body: body, reply: `{}`}
				for pass := range 2 {
					wire, _ := f.post(x)
					h, err := f.v.Lookup(t.Context(), token.EMAIL, "USER@example.org")
					require.NoError(t, err)
					var fields map[string]json.RawMessage
					require.NoError(t, json.Unmarshal([]byte(wire), &fields))
					var messages []struct{ Content string }
					require.NoError(t, json.Unmarshal(fields[key], &messages))
					require.NotEmpty(t, messages)
					got, _, _ := strings.Cut(messages[len(messages)-1].Content, "\n[igy]")
					want := `open C:\Users\x\` + h + `_backup now`
					if got != want {
						t.Errorf("pass %d: got %q, want %q", pass, got, want)
					}
				}
			})
		}
	}
}

func TestEscapedCopyKeepsPrecedingUnits(t *testing.T) {
	f := setup(t)
	h := quotedPassword(t, f)
	for _, prefix := range []string{`\\`, `\"`, `\/`, `\u0041`, `\uD83D\uDE80`} {
		for _, middle := range []string{`fake\u0022quoted-pass`, `fake\\u0022quoted-pass`} {
			text := "folder:" + prefix + middle + "_backup"
			require.Equal(t, "folder:"+prefix+h+"_backup", forwarded(t, f, anth, text), text)
		}
	}
}

func TestEscapedInitialAfterCompleteUnit(t *testing.T) {
	f := setup(t)
	h, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.EMAIL, Value: "USER@example.org"})
	require.NoError(t, err)
	for _, prefix := range []string{`\`, `\\`, `\\\\`, `\"`, `\/`, `\u005c`} {
		input := `open C:\Users\x` + prefix + `\u0055SER@example.org_backup`
		want := `open C:\Users\x` + prefix + h + `_backup`
		require.Equal(t, want, forwarded(t, f, anth, input), input)
	}
}

func TestEscapedCopyInSerializedString(t *testing.T) {
	f := setup(t)
	h := quotedPassword(t, f)
	for _, prefix := range []string{`\\`, `\"`, `\/`, `\u005c`} {
		input := `{"path":"` + prefix + `fake\u0022quoted-pass_backup"}`
		want := `{"path":"` + prefix + h + `_backup"}`
		require.Equal(t, want, forwarded(t, f, anth, input))
	}
	// A raw match beginning at the f of a serialized form feed must
	// not leave a dangling backslash before the handle.
	input := `INFO {"path":"\fake\u0022quoted-pass"}`
	require.Equal(t, `INFO {"path":"`+h+`"}`, forwarded(t, f, resp, input))
	wrapped := fmt.Sprintf(`INFO {"data":%q}`, strings.TrimPrefix(input, "INFO "))
	want := fmt.Sprintf(`INFO {"data":%q}`, `{"path":"`+h+`"}`)
	require.Equal(t, want, forwarded(t, f, anth, wrapped))
}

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
