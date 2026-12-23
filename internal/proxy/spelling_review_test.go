package proxy_test

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/proxy"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

// savedSpellings lists the entries and aliases of the vault, so a test can
// show a request registered nothing.
func savedSpellings(t *testing.T, path string) string {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	require.NoError(t, err)
	defer func() { require.NoError(t, db.Close()) }()
	return fmt.Sprint(tableRows(t, db, "entries"), tableRows(t, db, "aliases"))
}

// share is every item under the golden tag; otherwise each API and mode
// takes its own sixth, so the default run still covers every item once.
func share(x exchange, items []string) []string {
	if fullCorpus {
		return items
	}
	turn := slices.Index([]proxy.Mode{proxy.Restore, proxy.MaskOnly}, x.mode)*3 + slices.Index([]string{anth, chat, resp}, x.path)
	var mine []string
	for i, item := range items {
		if i%6 == turn {
			mine = append(mine, item)
		}
	}
	return mine
}

// spellingCase runs body for every API and mode against a fresh vault that
// holds saved, each spelling under one handle.
func spellingCase(t *testing.T, kind token.Type, saved []string, body func(*testing.T, *fixture, exchange, string)) {
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		for _, path := range []string{anth, chat, resp} {
			t.Run(fmt.Sprint(saved, mode, path), func(t *testing.T) {
				f := setup(t)
				var handle string
				for _, spelling := range saved {
					got, err := f.v.Register(t.Context(), vault.Entry{Type: kind, Value: spelling})
					require.NoError(t, err)
					require.Contains(t, []string{"", got}, handle)
					handle = got
				}
				body(t, f, exchange{mode: mode, path: path, reply: `{}`}, handle)
			})
		}
	}
}

// userBody is a request to path with one user message per content, in the
// one field that endpoint reads.
func userBody(t *testing.T, path string, contents ...string) string {
	t.Helper()
	messages := make([]any, len(contents))
	for i, c := range contents {
		messages[i] = map[string]any{"role": "user", "content": c}
	}
	body := map[string]any{"model": "fake", "messages": messages}
	switch path {
	case anth:
		body["max_tokens"] = 64
	case resp:
		body = map[string]any{"model": "fake", "input": messages}
	}
	data, err := json.Marshal(body)
	require.NoError(t, err)
	return string(data)
}

// userTexts lists, whole, the user message texts the provider received at
// path, from the field that endpoint reads.
func userTexts(t *testing.T, path, sent string) []string {
	t.Helper()
	var wire struct {
		Messages, Input []struct{ Role, Content string }
	}
	require.NoError(t, json.Unmarshal([]byte(sent), &wire))
	items := wire.Messages
	if path == resp {
		items = wire.Input
	}
	var out []string
	for _, m := range items {
		if m.Role == "user" {
			out = append(out, m.Content)
		}
	}
	return out
}

// requireSent checks each text the provider got is the wanted one, followed
// at most by igy's own notice lines.
func requireSent(t *testing.T, want, got []string) {
	t.Helper()
	require.Len(t, got, len(want))
	for i := range want {
		rest, ok := strings.CutPrefix(got[i], want[i])
		require.True(t, ok, "sent %q, want %q", got[i], want[i])
		for _, line := range strings.Split(rest, "\n")[1:] {
			require.True(t, strings.HasPrefix(line, "[igy] "), "sent %q, want %q", got[i], want[i])
		}
		require.True(t, rest == "" || strings.HasPrefix(rest, "\n"), "sent %q, want %q", got[i], want[i])
	}
}

// sends posts contents and returns the texts the provider got, checking
// that nothing was registered.
func (f *fixture) sends(x exchange, contents ...string) []string {
	t := f.t
	t.Helper()
	before := savedSpellings(t, f.cfg.Paths.VaultDB)
	x.body = userBody(t, x.path, contents...)
	sent, _ := f.post(x)
	require.Equal(t, before, savedSpellings(t, f.cfg.Paths.VaultDB), "a send registered a spelling")
	return userTexts(t, x.path, sent)
}

// refuses checks a request is refused with nothing sent or written.
func (f *fixture) refuses(x exchange, contents ...string) {
	t := f.t
	t.Helper()
	before := vaultState(t, f.cfg.Paths.VaultDB)
	x.body = userBody(t, x.path, contents...)
	require.Contains(t, f.refused(x), "[igy]")
	require.Equal(t, before, vaultState(t, f.cfg.Paths.VaultDB))
}

// Only a deliberately registered decimal spelling participates in text.
func TestReservedNumericFormInStrings(t *testing.T) {
	spellingCase(t, token.PHONE, []string{"0.1234-5678", "0.12345678"}, func(t *testing.T, f *fixture, x exchange, h string) {
		got := f.sends(x, "call 0.12345678 today")
		requireSent(t, []string{"call " + h + " today"}, got)
		f.refuses(x, `{"n":0.12345678,"s":"0.12345678"}`)
		f.refuses(x, "[0.12345678]\n[2]")
	})
}

// R1-2: strict mode refuses escaped additions, even in shadowed members.
func TestLaterSpellingEscapedInProse(t *testing.T) {
	for _, tc := range []struct {
		kind    token.Type
		escaped string
		saved   []string
	}{
		{token.KEY, `fak\u0065Marker`, []string{`"fakeMarker"`, "fakeMarker"}},
		{token.NAME, `Cas\u0065y Mock`, []string{"Casey   Mock", "Casey Mock"}},
	} {
		spellingCase(t, tc.kind, tc.saved, func(t *testing.T, f *fixture, x exchange, _ string) {
			f.refuses(x, `payload={"v":"`+tc.escaped+`"} sent`)
			f.refuses(x, `{"v":"`+tc.escaped+`","v":"safe"}`)
		})
	}
}

// R2-1, R5-3: ordinary neighbours of any script allow a simple edit.
// Delimiting quotes refuse the addition; encoding rejects the request.
func TestSpellingMaskedWhereOriginalIs(t *testing.T) {
	places := []string{
		"%s로", "번호는 %s로 연락", "%s번", "전화%s", "%s원", "тел%s", "电话%s号",
		"x%s", "%s_", "a_%s", "call%%20%s\\n", "call\\\\u0020%s\\n",
	}
	for _, tc := range []struct {
		original, form string
		saved          []string
	}{
		{"1-202-555-0175", "1.202.555.0175", []string{"1-202-555-0175", "1.202.555.0175"}},
		{"0.1234-5678", "0.12345678", []string{"0.1234-5678", "0.12345678"}},
	} {
		spellingCase(t, token.PHONE, tc.saved, func(t *testing.T, f *fixture, x exchange, h string) {
			contents, want := make([]string, 0, 2*len(places)), make([]string, 0, 2*len(places))
			for _, place := range share(x, places) {
				if strings.HasPrefix(place, "%s") || strings.HasSuffix(place, "%s") || strings.Contains(place, `\`) {
					f.refuses(x, fmt.Sprintf(place, tc.form))
				} else {
					contents = append(contents, fmt.Sprintf(place, tc.form))
					want = append(want, fmt.Sprintf(place, h))
				}
				if strings.Contains(place, `\`) {
					f.refuses(x, fmt.Sprintf(place, tc.original))
					continue
				}
				contents = append(contents, fmt.Sprintf(place, tc.original))
				want = append(want, fmt.Sprintf(place, h))
			}
			requireSent(t, want, f.sends(x, contents...))
		})
	}
}

// R3-1: Unicode escapes refuse even for the original when additions exist.
func TestSpellingNextToEscape(t *testing.T) {
	places := []string{
		`\u0020%s`, `%s\u0020`, `\u00a0%s`, `\uc804\ud654%s`, `%s\ub85c`, `\n%s`, `%s\n`, `\t%s`, `%s\t`,
	}
	spellingCase(t, token.PHONE, []string{"1-202-555-0175", "1.202.555.0175"}, func(t *testing.T, f *fixture, x exchange, h string) {
		contents, want := make([]string, 0, len(places)), make([]string, 0, len(places))
		for _, place := range share(x, places) {
			f.refuses(x, `payload={"v":"`+fmt.Sprintf(place, "1.202.555.0175")+`"}`)
			control := `payload={"v":"` + fmt.Sprintf(place, "1-202-555-0175") + `"}`
			if strings.Contains(place, `\u`) {
				f.refuses(x, control)
			} else {
				contents = append(contents, control)
				want = append(want, `payload={"v":"`+fmt.Sprintf(place, h)+`"}`)
			}
		}
		if len(contents) != 0 {
			requireSent(t, want, f.sends(x, contents...))
		}
	})
}

// Review 54-5: an added spelling with a separator whose decoded neighbour a
// number can hold (a sign, decimal point, digit or a digit's exponent
// before it; a decimal point, digit, exponent or sign after it) refuses
// the request, in prose and in documents alike, in either member order and
// whatever the depth or prefix; it is never split. Covers R1-3, R3-2,
// R4-1..R4-3 and R5-1..R5-2 with the reserved decimal 0.12345678 and the
// dotted 1.202.555.0175. Plain near misses pass; encoded and JSON
// controls refuse independently of a match.
func TestNumericAmbiguousSpellingRefused(t *testing.T) {
	pad := strings.Repeat(" ", 31)
	prefixed := func(n int) []string {
		inner := "[" + strings.Repeat("[],", n) + "-S]"
		return []string{`{"v":"` + inner + `","v":2}` + "\n[2]", `{"v":2,"v":"` + inner + `"}` + "\n[2]", `{"v":"` + inner + `"}` + "\n[2]"}
	}
	shapes := slices.Concat([]string{
		"id S0 now", "7.S", "S.5", "3S", "Se5", "1eS", `S\u0033 in prose`, "-S", "list:\n-S", "call me, -S, tomorrow",
		"call S.", "S-3",
		`{"n":"[-S]","n":2}` + "\n[2]", `{"n":2,"n":"[-S]"}` + "\n[2]", `{"n":"[-S]"}` + "\n[2]",
		`{"n":"{\"a\": -S}","n":2}` + "\n[2]", `{"n":"[\t-S]"}` + "\n[2]", `{"n":"[` + pad + `-S]","n":2}` + "\n[2]",
		`{"n":"[-S ` + pad + `]","n":2}` + "\n[2]", `{"n":"[S\u0033]","n":2}` + "\n[2]", `{"n":"[Se\u0033]","n":2}` + "\n[2]",
		"[-S]\n[2]", `payload={"v":"S\u0033"}`, `payload=["\n",-S]`, `payload=["text",-S]`, `payload=[-S,"\t"]`,
		`payload=["%22",-S]`,
	}, prefixed(63), prefixed(64), prefixed(65))
	for _, tc := range []struct {
		spelling, near string
		saved          []string
	}{
		{"0.12345678", "0.12345679", []string{"0.1234-5678", "0.12345678"}},
		{"1.202.555.0175", "1.202.555.0176", []string{"1-202-555-0175", "1.202.555.0175"}},
	} {
		spellingCase(t, token.PHONE, tc.saved, func(t *testing.T, f *fixture, x exchange, _ string) {
			near := make([]string, 0, len(shapes))
			for _, shape := range share(x, shapes) {
				f.refuses(x, strings.ReplaceAll(shape, "S", tc.spelling))
				control := strings.ReplaceAll(shape, "S", tc.near)
				scalar := tc.near == "0.12345679" && (shape == "-S" || shape == "list:\n-S" || shape == "Se5" || shape == "3S")
				if scalar || strings.Contains(shape, `\u`) || strings.Contains(shape, "%22") || strings.Contains(shape, "\n[2]") {
					f.refuses(x, control)
				} else {
					near = append(near, control)
				}
			}
			if len(near) != 0 {
				requireSent(t, near, f.sends(x, near...))
			}
		})
	}
}
