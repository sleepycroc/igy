package proxy_test

import (
	"testing"

	"github.com/sleepycroc/igy/internal/token"
)

// An added spelling with a separator is masked in ordinary string content.
func TestEverySavedSpellingInStrings(t *testing.T) {
	for _, tc := range []struct {
		content, masked string
		saved           []string
	}{
		{"call 1.202.555.0175 today", "call H today", []string{"1-202-555-0175", "1.202.555.0175"}},
		{"call 1 202 555 0175 today", "call H today", []string{"1-202-555-0175", "1 202 555 0175"}},
		{`["1.202.555.0175"]`, `["H"]`, []string{"1-202-555-0175", "1.202.555.0175"}},
	} {
		spellingCase(t, token.PHONE, tc.saved, func(t *testing.T, f *fixture, x exchange, h string) {
			requireSent(t, []string{replaceH(tc.masked, h)}, f.sends(x, tc.content))
		})
	}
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
	for _, saved := range [][]string{{"1-202-555-0175"}, {"1-202-555-0175", "12025550175"}} {
		spellingCase(t, token.PHONE, saved, func(t *testing.T, f *fixture, x exchange, h string) {
			requireSent(t, kept, f.sends(x, kept...))
			requireSent(t, []string{`["` + h + `","12025550175"]`}, f.sends(x, `[12025550175,"12025550175"]`))
		})
	}
	spellingCase(t, token.PHONE, []string{"+01-202-555-0175"}, func(t *testing.T, f *fixture, x exchange, _ string) {
		requireSent(t, []string{"call 012025550175 today"}, f.sends(x, "call 012025550175 today"))
	})
}

func TestUnsavedSpellingStaysInStrings(t *testing.T) {
	spellingCase(t, token.PHONE, []string{"1-202-555-0175", "1.202.555.0175"}, func(t *testing.T, f *fixture, x exchange, _ string) {
		const content = "call 1.202.555.0176, 2025550175 or 1-202-555-0176"
		requireSent(t, []string{content}, f.sends(x, content))
	})
}
