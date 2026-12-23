package proxy_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

// An added spelling with a separator is masked in ordinary string content;
// a number-shaped string that is no saved spelling passes as sent.
func TestEverySavedSpellingInStrings(t *testing.T) {
	saved := []string{"1-202-555-0175", "1.202.555.0175", "1 202 555 0175"}
	spellingCase(t, token.PHONE, saved, func(t *testing.T, f *fixture, x exchange, h string) {
		const unsaved = "call 1.202.555.0176, 2025550175 or 1-202-555-0176"
		got := f.sends(x, "call 1.202.555.0175 today", "call 1 202 555 0175 today", unsaved)
		requireSent(t, []string{"call " + h + " today", "call " + h + " today", unsaved}, got)
		f.refuses(x, `["1.202.555.0175"]`)
	})
}

// Review 54-6: a spelling that decodes to digits only, raw, escaped or
// percent-encoded, gets exactly what 8f9a7ad gives it, in either member
// order: these strings pass as sent, and only #49's number path quotes a
// saved JSON number.
func TestDigitsOnlySpellingAsOnMain(t *testing.T) {
	kept := []string{
		"call 12025550175 today", `payload={"v":"12025\u003550175"}`, "call%2012025550175", "payload=[12025550175]",
		`{"v":"[12025\u003550175]","v":2}` + "\n[2]", `{"v":2,"v":"[12025\u003550175]"}` + "\n[2]",
		"[12025550175]\n[2]", "[12025550175]\n[igy] hello",
	}
	spellingCase(t, token.PHONE, []string{"1-202-555-0175"}, func(t *testing.T, f *fixture, x exchange, h string) {
		for range 2 {
			got := f.sends(x, append([]string{`[12025550175,"12025550175"]`}, kept...)...)
			requireSent(t, append([]string{`["` + h + `","12025550175"]`}, kept...), got)
			_, err := f.v.Register(t.Context(), vault.Entry{Type: token.PHONE, Value: "12025550175"})
			require.ErrorIs(t, err, vault.ErrUnsafeAlias)
		}
	})
	spellingCase(t, token.PHONE, []string{"+01-202-555-0175"}, func(t *testing.T, f *fixture, x exchange, _ string) {
		requireSent(t, []string{"call 012025550175 today"}, f.sends(x, "call 012025550175 today"))
	})
}
