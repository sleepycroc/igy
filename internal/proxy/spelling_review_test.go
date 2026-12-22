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

// spellingCase runs body for every API and mode against a fresh vault that
// holds saved, each spelling under one handle.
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

func spellingCase(t *testing.T, kind token.Type, saved []string, body func(*testing.T, *fixture, exchange, string)) {
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		for _, path := range []string{anth, chat, resp} {
			t.Run(fmt.Sprint(saved, mode, path), func(t *testing.T) {
				f := setup(t)
				var handle string
				for _, spelling := range saved {
					got, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: kind, Value: spelling})
					require.NoError(t, err)
					require.Contains(t, []string{"", got}, handle)
					handle = got
				}
				body(t, f, exchange{mode: mode, path: path, reply: `{}`}, handle)
			})
		}
	}
}

// sends posts contents and returns what the provider got for each, without
// igy's notices, checking that nothing was registered.
func (f *fixture) sends(x exchange, contents ...string) []string {
	t := f.t
	t.Helper()
	before := savedSpellings(t, f.cfg.Paths.VaultDB)
	x.body = userMessages(t, contents...)
	sent, _ := f.post(x)
	require.Equal(t, before, savedSpellings(t, f.cfg.Paths.VaultDB), "a send registered a spelling")
	got := userContents(t, sent)
	for i, s := range got {
		got[i], _, _ = strings.Cut(s, "\n[igy] ")
	}
	return got
}

// refuses checks a request is refused with nothing sent or written.
func (f *fixture) refuses(x exchange, contents ...string) {
	t := f.t
	t.Helper()
	before := vaultState(t, f.cfg.Paths.VaultDB)
	x.body = userMessages(t, contents...)
	f.refused(x)
	require.Equal(t, before, vaultState(t, f.cfg.Paths.VaultDB))
}

// Review 54-1 R1-1: a numeric form the vault reserved is masked in strings
// with the handle a JSON number of it gets, whatever a domestic phone
// reading would make of its digits.
func TestReservedNumericFormInStrings(t *testing.T) {
	// 012025550175 is no JSON number, so its bracketed line is prose.
	for _, tc := range []struct {
		saved, form, doc string
		fields           []string
	}{
		{"+0.1234-5678", "0.12345678", `{"n":0.12345678,"s":"0.12345678"}`, []string{"n", "s"}},
		{"+01-202-555-0175", "012025550175", `{"s":"012025550175"}`, []string{"s"}},
	} {
		spellingCase(t, token.PHONE, []string{tc.saved}, func(t *testing.T, f *fixture, x exchange, h string) {
			got := f.sends(x, "call "+tc.form+" today", tc.doc)
			require.Equal(t, "call "+h+" today", got[0])
			var doc map[string]string
			require.NoError(t, json.Unmarshal([]byte(got[1]), &doc))
			want := make(map[string]string)
			for _, name := range tc.fields {
				want[name] = h
			}
			require.Equal(t, want, doc)
			if json.Valid([]byte(tc.form)) {
				f.refuses(x, "["+tc.form+"]\n[2]")
			} else {
				require.Equal(t, []string{"[" + h + "]\n[2]"}, f.sends(x, "["+tc.form+"]\n[2]"))
			}
		})
	}
}

// Review 54-1 R1-2: a spelling added later under a handle is masked where
// it is escaped inside prose, as the original is.
func TestLaterSpellingEscapedInProse(t *testing.T) {
	for _, tc := range []struct {
		kind           token.Type
		escaped, plain string
		saved          []string
	}{
		{token.KEY, `fak\u0065Marker`, "fakeMarker", []string{`"fakeMarker"`, "fakeMarker"}},
		{token.NAME, `Cas\u0065y Mock`, "Casey Mock", []string{"Casey   Mock", "Casey Mock"}},
	} {
		spellingCase(t, tc.kind, tc.saved, func(t *testing.T, f *fixture, x exchange, h string) {
			got := f.sends(x, `payload={"v":"`+tc.escaped+`"} sent`, `{"v":"`+tc.escaped+`","v":"safe"}`)
			require.Equal(t, `payload={"v":"`+h+`"} sent`, got[0])
			require.Equal(t, `{"v":"`+h+`","v":"safe"}`, got[1])
			require.NotContains(t, strings.Join(got, "\n"), tc.plain)
		})
	}
}

// Review 54-2 R2-1, 54-5 R5-3: an added spelling is masked wherever the
// original is masked in the same place, judged by its decoded neighbours:
// a letter of any script, an underscore, or an escape that decodes to one.
func TestSpellingMaskedWhereOriginalIs(t *testing.T) {
	places := []string{
		"%s로", "번호는 %s로 연락", "%s번", "전화%s", "%s원", "тел%s", "电话%s号",
		"x%s", "%s_", "a_%s", "call%%20%s\\n", "call\\\\u0020%s\\n",
	}
	for _, tc := range []struct {
		original, form string
		saved          []string
	}{
		{"1-202-555-0175", "12025550175", []string{"1-202-555-0175"}},
		{"1-202-555-0175", "1.202.555.0175", []string{"1-202-555-0175", "1.202.555.0175"}},
		{"+0.1234-5678", "0.12345678", []string{"+0.1234-5678"}},
	} {
		spellingCase(t, token.PHONE, tc.saved, func(t *testing.T, f *fixture, x exchange, h string) {
			contents, want := make([]string, 0, 2*len(places)), make([]string, 0, 2*len(places))
			for _, place := range share(x, places) {
				contents = append(contents, fmt.Sprintf(place, tc.form), fmt.Sprintf(place, tc.original))
				want = append(want, fmt.Sprintf(place, h), fmt.Sprintf(place, h))
			}
			require.Equal(t, want, f.sends(x, contents...))
		})
	}
}

// Review 54-3 R3-1: next to an escape, an added spelling is judged by the
// escaped character, as the original is: masked with the escape kept.
func TestSpellingNextToEscape(t *testing.T) {
	places := []string{
		`\u0020%s`, `%s\u0020`, `\u00a0%s`, `\uc804\ud654%s`, `%s\ub85c`, `\n%s`, `%s\n`, `\t%s`, `%s\t`,
	}
	spellingCase(t, token.PHONE, []string{"1-202-555-0175"}, func(t *testing.T, f *fixture, x exchange, h string) {
		contents, want := make([]string, 0, 4*len(places)), make([]string, 0, 4*len(places))
		for _, place := range share(x, places) {
			for _, spelling := range []string{"12025550175", "1-202-555-0175"} {
				contents = append(contents, `payload={"v":"`+fmt.Sprintf(place, spelling)+`"}`)
				want = append(want, `payload={"v":"`+fmt.Sprintf(place, h)+`"}`)
			}
		}
		require.Equal(t, want, f.sends(x, contents...))
	})
}

// Review 54-5: an added spelling whose decoded neighbour a number can hold
// (a sign, decimal point or digit before it; a decimal point, digit,
// exponent or sign after it) is numeric-ambiguous and refuses the request,
// in prose and in documents alike, whatever the member order, depth or
// prefix length; it is never split. Covers R1-3, R3-2, R4-1..R4-3 and
// R5-1..R5-2. A record a masked original breaks is refused too, and a near
// miss in the same shape goes through as sent.
func TestNumericAmbiguousSpellingRefused(t *testing.T) {
	pad := strings.Repeat(" ", 31)
	shapes := []string{
		"id 120255501750 now", "0.12025550175", "12025550175.5", "3.12025550175", "12025550175e5", "1e12025550175",
		`12025550175.\u0033 in prose`, "-12025550175", "list:\n-12025550175", "call me, -12025550175, tomorrow",
		"x.12025550175", "call 12025550175.", "12025550175-3",
		`{"n":"[-12025550175]","n":2}` + "\n[2]", `{"n":2,"n":"[-12025550175]"}` + "\n[2]",
		`{"n":"[-12025550175]"}` + "\n[2]", `{"n":"{\"a\": -12025550175}","n":2}` + "\n[2]",
		`{"n":"[\t-12025550175]"}` + "\n[2]", `{"n":"[` + pad + `-12025550175]","n":2}` + "\n[2]",
		`{"n":"[-12025550175 ` + pad + `]","n":2}` + "\n[2]", `{"n":"[12025550175.\u0033]","n":2}` + "\n[2]",
		`{"n":"[12025550175e\u0033]","n":2}` + "\n[2]", `{"n":"[1e12025550175]"}` + "\n[2]",
		"[120255501750]\n[2]", "[-12025550175]\n[2]", `payload={"v":"12025550175.\u0033"}`,
		`payload=["\n",-12025550175]`, `payload=["text",-12025550175]`, `payload=[-12025550175,"\t"]`,
		`payload=["%22",-12025550175]`,
	}
	prefixed := func(n int) []string {
		inner := "[" + strings.Repeat("[],", n) + "-12025550175]"
		return []string{
			`{"v":"` + inner + `","v":2}` + "\n[2]", `{"v":2,"v":"` + inner + `"}` + "\n[2]",
			`{"v":"` + inner + `"}` + "\n[2]",
		}
	}
	shapes = slices.Concat(shapes, prefixed(63), prefixed(64), prefixed(65))
	spellingCase(t, token.PHONE, []string{"1-202-555-0175"}, func(t *testing.T, f *fixture, x exchange, _ string) {
		for _, shape := range share(x, shapes) {
			f.refuses(x, shape)
			near := strings.ReplaceAll(shape, "12025550175", "12025550176")
			require.Equal(t, []string{near}, f.sends(x, near))
		}
	})
	spellingCase(t, token.PHONE, []string{"1-202-555-0175", "1.202.555.0175"}, func(_ *testing.T, f *fixture, x exchange, _ string) {
		f.refuses(x, "call me, -1.202.555.0175, tomorrow")
	})
	spellingCase(t, token.PHONE, []string{"12025550175"}, func(_ *testing.T, f *fixture, x exchange, _ string) {
		f.refuses(x, "[-12025550175]\n[2]")
	})
}
