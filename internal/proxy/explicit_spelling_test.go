package proxy_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

func TestProxyDoesNotRegisterSpelling(t *testing.T) {
	f := setup(t)
	h, err := f.v.Register(t.Context(), vault.Entry{Type: token.EMAIL, Value: "FAKEu003c@EXAMPLE.INVALID"})
	require.NoError(t, err)
	got := f.sends(exchange{path: resp, reply: `{}`}, "hi FakeU003C@Example.Invalid now")
	requireSent(t, []string{"hi " + h + " now"}, got)
}

func TestExplicitSpellingGate(t *testing.T) {
	for _, tc := range []struct{ name, text string }{
		{"alternating", "call 1.2%" + strings.Repeat("5Cu0025", 150) + "302.555.0175 now"},
		{"percent", "unrelated %41"},
		{"unicode", `unrelated \u0041`},
		{"nested", `{"v":"hello"}`},
		{"lines", "true\n[2]"},
		{"form", "call+1+202+555+0175+today"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t)
			for _, value := range []string{"1-202-555-0175", "1.202.555.0175"} {
				_, err := f.v.Register(t.Context(), vault.Entry{Type: token.PHONE, Value: value})
				require.NoError(t, err)
			}
			if tc.name == "form" {
				_, err := f.v.Register(t.Context(), vault.Entry{Type: token.PHONE, Value: "1 202 555 0175"})
				require.NoError(t, err)
			}
			f.refuses(exchange{path: resp, mode: "restore"}, "first@example.invalid", tc.text)
		})
	}
}

func TestExplicitSpellingFormSpace(t *testing.T) {
	spellingCase(t, token.NAME, []string{"Alpha   Test", "Alpha Test"}, func(_ *testing.T, f *fixture, x exchange, _ string) {
		f.refuses(x, "call+Alpha+Test+today")
	})
}

func TestExplicitSpellingMemberOrder(t *testing.T) {
	f := setup(t)
	for _, value := range []string{`"abcxyz"`, "abcxyz"} {
		_, err := f.v.Register(t.Context(), vault.Entry{Type: token.KEY, Value: value})
		require.NoError(t, err)
	}
	for _, members := range []string{`"xyz":7,"z":"abc"`, `"z":"abc","xyz":7`} {
		deep := "hello %" + strings.Repeat("25", 400) + "41"
		body := `{"input":"` + deep + `","metadata":{` + members + `}}`
		require.Contains(t, f.refused(exchange{path: resp, mode: "restore", body: body}), "[igy]")
	}
}

func TestOriginalOnlyHasNoSpellingGate(t *testing.T) {
	f := setup(t)
	_, err := f.v.Register(t.Context(), vault.Entry{Type: token.PHONE, Value: "+0.1234-5678"})
	require.NoError(t, err)
	text := "call 0.12345678 now"
	requireSent(t, []string{text}, f.sends(exchange{path: resp, reply: `{}`}, text))
}
