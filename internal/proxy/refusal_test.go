package proxy_test

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/proxy"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

// vaultState hashes every row of every table of a vault database, so a test
// can tell whether a request wrote anything at all.
func vaultState(t *testing.T, path string) string {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	require.NoError(t, err)
	defer func() { require.NoError(t, db.Close()) }()
	tables, err := db.QueryContext(t.Context(), "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
	require.NoError(t, err)
	defer func() { require.NoError(t, tables.Close()) }()
	var names []string
	for tables.Next() {
		var name string
		require.NoError(t, tables.Scan(&name))
		names = append(names, name)
	}
	require.NoError(t, tables.Err())
	sum := sha256.New()
	for _, name := range names {
		_, err = fmt.Fprintln(sum, name, tableRows(t, db, name))
		require.NoError(t, err)
	}
	return hex.EncodeToString(sum.Sum(nil))
}

// tableRows lists a table's rows, sorted, in printed form.
func tableRows(t *testing.T, db *sql.DB, name string) []string {
	t.Helper()
	rows, err := db.QueryContext(t.Context(), `SELECT * FROM "`+name+`"`)
	require.NoError(t, err)
	defer func() { require.NoError(t, rows.Close()) }()
	columns, err := rows.Columns()
	require.NoError(t, err)
	var lines []string
	for rows.Next() {
		values := make([]any, len(columns))
		pointers := make([]any, len(columns))
		for i := range values {
			pointers[i] = &values[i]
		}
		require.NoError(t, rows.Scan(pointers...))
		lines = append(lines, fmt.Sprintf("%q", values))
	}
	require.NoError(t, rows.Err())
	slices.Sort(lines)
	return lines
}

// Review 13 R13-1: a refused request leaves the vault byte-identical: no
// value is registered and no notice is claimed, so the next request is
// treated as if the refused one never came. Here the refusal comes after
// masking found a new email: a top-level control holds a saved number.
func TestRefusedRequestLeavesVaultUnchanged(t *testing.T) {
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		for _, path := range []string{anth, chat, resp} {
			t.Run(fmt.Sprint(mode, path), func(t *testing.T) {
				f := setup(t)
				_, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.CARD, Value: "4111 1111 1111 1111"})
				require.NoError(t, err)
				for _, tc := range []struct{ content, value, prefix string }{
					{"mail fresh@example.invalid", "fresh@example.invalid", "⟦EMAIL:"},
					{"--password opaque42", "opaque42", "⟦PW:"},
				} {
					body := userMessages(t, tc.content)
					before := vaultState(t, f.cfg.Paths.VaultDB)
					f.refused(exchange{mode: mode, path: path, body: withControl(t, body)})
					require.Equal(t, before, vaultState(t, f.cfg.Paths.VaultDB))
					sent, _ := f.post(exchange{mode: mode, path: path, body: body, reply: `{}`})
					got := userContents(t, sent)[0]
					require.NotContains(t, got, tc.value)
					require.Contains(t, got, tc.prefix)
				}
			})
		}
	}
}

// withControl adds a top-level max_tokens equal to the saved card number.
func withControl(t *testing.T, body string) string {
	t.Helper()
	var m map[string]any
	d := json.NewDecoder(strings.NewReader(body))
	d.UseNumber()
	require.NoError(t, d.Decode(&m))
	m["max_tokens"] = json.Number("4111111111111111")
	data, err := json.Marshal(m)
	require.NoError(t, err)
	return string(data)
}

// Review 14 R14-1: nothing new is ever detected from a number token, on any
// path: with a structural saved value present (which sends the document to
// the text path), an unsaved card-like number is forwarded unchanged while
// the email beside it and the saved value are masked.
func TestUnsavedNumbersNeverDetected(t *testing.T) {
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		for _, path := range []string{anth, chat, resp} {
			t.Run(fmt.Sprint(mode, path), func(t *testing.T) {
				f := setup(t)
				pw, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: "absent,word"})
				require.NoError(t, err)
				for _, content := range []string{
					`[4111111111111111,"new@example.invalid"]`,
					`["absent,word",4111111111111111,"new@example.invalid"]`,
					`{"at":1700000000000,"to":"new@example.invalid"}`,
					`{"password":4111111111111111,"to":"new@example.invalid"}`,
				} {
					sent, _ := f.post(exchange{mode: mode, path: path, body: userMessages(t, content), reply: `{}`})
					got := userContents(t, sent)[0]
					require.NotContains(t, got, "new@example.invalid", content)
					require.Contains(t, got, "⟦EMAIL:", content)
					require.NotContains(t, got, "absent,word", content)
					for _, number := range []string{"4111111111111111", "1700000000000"} {
						require.Equal(t, strings.Count(content, number), strings.Count(got, number), content)
					}
					if strings.Contains(content, "absent,word") {
						require.Contains(t, got, pw)
					}
				}
			})
		}
	}
}

// Review 13 R13-2: no byte of a request is replaced for a check, so a saved
// value made with a digit never matches a number that is not there, and no
// notice reaches the model for it.
func TestCheckNeverRewritesNumbers(t *testing.T) {
	for _, saved := range [][]string{{"0]"}, {"0", "fake,Breeze"}} {
		for _, path := range []string{anth, chat, resp} {
			t.Run(fmt.Sprint(path, saved), func(t *testing.T) {
				f := setup(t)
				for _, value := range saved {
					_, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: value})
					require.NoError(t, err)
				}
				sent, _ := f.post(exchange{path: path, body: userMessages(t, "[17]"), reply: `{}`})
				require.Equal(t, []string{"[17]"}, userContents(t, sent))
			})
		}
	}
}

// Review 13 R13-3: caller text that equals what igy writes for a sibling
// document, notices included, is the caller's: its bytes reach the provider
// as sent, in either order, followed at most by igy's own notices.
func TestEchoedNoticesStayCallerText(t *testing.T) {
	for _, path := range []string{anth, chat, resp} {
		t.Run(path, func(t *testing.T) {
			f := setup(t)
			_, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PHONE, Value: "1-202-555-0175"})
			require.NoError(t, err)
			pw, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: "fakeBreeze"})
			require.NoError(t, err)
			const doc = `[12025550175,"fakeBreeze"]`
			echo := `[12025550175,"` + pw + `"]` + "\n[igy] masked: password in model-bound text -> " + pw +
				"\n[igy] token info: " + pw + " = password"
			for _, order := range [][]string{{doc, echo}, {echo, doc}} {
				sent, _ := f.post(exchange{path: path, body: userMessages(t, order...), reply: `{}`})
				got := userContents(t, sent)
				caller := slices.IndexFunc(got, func(s string) bool { return s == echo || strings.HasPrefix(s, echo+"\n[igy] ") })
				require.GreaterOrEqual(t, caller, 0, got)
				require.NotContains(t, got[1-caller], "12025550175")
			}
		})
	}
}

// A document, string member or member name that is, as a whole, one saved
// value shaped like a document becomes that value's handle, as on f7a8f05,
// instead of being refused for losing its shape.
func TestWholeSavedDocumentBecomesHandle(t *testing.T) {
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		for _, path := range []string{anth, chat, resp} {
			t.Run(fmt.Sprint(mode, path), func(t *testing.T) {
				f := setup(t)
				h, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: "[42]"})
				require.NoError(t, err)
				for content, want := range map[string]string{
					"[42]":                 h,
					`["[42]",7]`:           `["` + h + `",7]`,
					`{"[42]":2E-03,"a":1}`: `{"` + h + `":2E-03,"a":1}`,
				} {
					sent, _ := f.post(exchange{mode: mode, path: path, body: userMessages(t, content), reply: `{}`})
					got := userContents(t, sent)
					require.Len(t, got, 1, content)
					require.True(t, got[0] == want || strings.HasPrefix(got[0], want+"\n[igy] "), got[0])
				}
			})
		}
	}
}

// Review 13 R13-4: a valid document of any size is processed in linear time,
// unchanged when nothing in it is saved; there is no element limit.
func TestLargeNumericArrays(t *testing.T) {
	sizes := []int{1 << 16}
	if fullCorpus {
		sizes = append(sizes, 1<<20)
	}
	for _, size := range sizes {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			f := setup(t)
			ones := strings.Repeat("1,", size-1)
			doc := "[" + ones + "1]"
			start := time.Now()
			require.Equal(t, doc, forwarded(t, f, resp, doc))
			t.Logf("%d elements, nothing saved: %s", size, time.Since(start))
			h, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: "42"})
			require.NoError(t, err)
			start = time.Now()
			require.Equal(t, "["+ones+`"`+h+`"]`, forwarded(t, f, resp, "["+ones+"42]"))
			t.Logf("%d elements, last one saved: %s", size, time.Since(start))
		})
	}
}
