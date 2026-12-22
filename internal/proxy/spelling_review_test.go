package proxy_test

import (
	"database/sql"
	"encoding/json"
	"fmt"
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
	for _, tc := range []struct{ saved, form, doc string }{
		{"+0.1234-5678", "0.12345678", `{"n":0.12345678,"s":"0.12345678"}`},
		{"+01-202-555-0175", "012025550175", `{"s":"012025550175"}`},
	} {
		spellingCase(t, token.PHONE, []string{tc.saved}, func(t *testing.T, f *fixture, x exchange, h string) {
			got := f.sends(x, "call "+tc.form+" today", tc.doc)
			require.Equal(t, "call "+h+" today", got[0])
			var doc map[string]string
			require.NoError(t, json.Unmarshal([]byte(got[1]), &doc))
			for _, v := range doc {
				require.Equal(t, h, v)
			}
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

// Review 54-1 R1-3: a saved spelling inside a longer number is not that
// spelling.
func TestSpellingTokenBoundaries(t *testing.T) {
	spellingCase(t, token.PHONE, []string{"1-202-555-0175"}, func(t *testing.T, f *fixture, x exchange, _ string) {
		longer := []string{"{\"n\":\"[120255501750]\",\"n\":2}\n[2]", "[120255501750]\n[2]", "id 120255501750 or 0.12025550175"}
		require.Equal(t, longer, f.sends(x, longer...))
	})
}
