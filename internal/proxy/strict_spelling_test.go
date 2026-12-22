package proxy_test

import (
	"fmt"
	"math/rand/v2"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/token"
)

// R9: the wire context must survive unrelated escapes, failed parses,
// alternate parses and the numeric document path.
func TestStrictSpellingRefusal(t *testing.T) {
	for _, tc := range []struct {
		kind  token.Type
		saved []string
		texts []string
	}{
		{token.EMAIL, []string{`c"asey"@example.invalid`, `C"asey"@EXAMPLE.INVALID`}, []string{
			`start\u0020done; call C"asey"@EXAMPLE.INVALID today`,
		}},
		{token.PHONE, []string{"+0.1234-5678"}, []string{
			`["%22,0.12345678,%22"]`, `50% done: %5B0.12345678%5D`,
			`payload=%5Cu005b0.12345678%5Cu005d`, `size=10" payload=[0.12345678,"ok"]`,
			`["0.12345678",1]`, `{"n":1,"v":"0.12345678"}`, `{"v":"0.12345678","n":1}`,
		}},
		{token.KEY, []string{`"FAKE\Z"`, `FAKE\Z`}, []string{`["FAKE\\Z-suffix"]`}},
	} {
		spellingCase(t, tc.kind, tc.saved, func(t *testing.T, f *fixture, x exchange, _ string) {
			for _, text := range share(x, tc.texts) {
				f.refuses(x, "other@example.invalid", text)
			}
		})
	}
}

// Generate every ordered pair of layers, plus deeper compositions. The
// only permissible sends are exact simple edits: the whole user text must
// equal the independently constructed result, not merely parse as JSON.
func TestStrictSpellingLayers(t *testing.T) {
	const spaced = "1 202 555 0175"
	rng := rand.New(rand.NewPCG(54, 10))
	layers := []func(string) string{
		func(s string) string { return mustJSON(t, []any{s, true, 37}) },
		func(s string) string { return mustJSON(t, s) },
		func(s string) string { return "[1]\n" + mustJSON(t, map[string]string{"v": s}) },
		func(s string) string { return "payload=" + url.QueryEscape(s) },
		func(s string) string { return strings.ReplaceAll(url.PathEscape(s), "1", "%31") },
		func(s string) string { return strings.ReplaceAll(s, "1", `\u0031`) },
	}
	cases := make([]string, 0, 2*len(layers)*len(layers))
	for _, outer := range layers {
		for _, inner := range layers {
			text := outer(inner("call " + spaced + " now"))
			cases = append(cases, text)
			for range 1 + rng.IntN(3) {
				text = layers[rng.IntN(len(layers))](text)
			}
			cases = append(cases, text)
		}
	}
	spellingCase(t, token.PHONE, []string{"1-202-555-0175", spaced}, func(t *testing.T, f *fixture, x exchange, owner string) {
		for _, text := range share(x, cases) {
			f.refuses(x, text)
		}
		for range corpusSize(8, 1) {
			prefix := fmt.Sprintf("call %d then ", rng.IntN(100))
			// A separate nested region must survive byte-for-byte. Its
			// generated contents cannot decode to the saved spelling.
			control := layers[rng.IntN(len(layers))](mustJSON(t, []any{"control", true, 37}))
			got := f.sends(x, prefix+spaced+" now", control)
			requireSent(t, []string{prefix + owner + " now", control}, got)
			require.NotContains(t, strings.Join(got, "\n"), spaced)
		}
	})
}

func TestStrictSpellingWireEscape(t *testing.T) {
	const dotted = "1.202.555.0175"
	spellingCase(t, token.PHONE, []string{"1-202-555-0175", dotted}, func(t *testing.T, f *fixture, x exchange, h string) {
		text := "call " + dotted + " or " + dotted + " now"
		requireSent(t, []string{"call " + h + " or " + h + " now"}, f.sends(x, text))
		// Same decoded text, but one occurrence was not on the wire.
		x.body = strings.Replace(userBody(t, x.path, text), dotted, `1\u002e202.555.0175`, 1)
		before := vaultState(t, f.cfg.Paths.VaultDB)
		require.Contains(t, f.refused(x), "[igy]")
		require.Equal(t, before, vaultState(t, f.cfg.Paths.VaultDB))
	})
}
