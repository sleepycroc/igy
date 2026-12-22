package vault

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/token"
)

func TestScanSpellingsFindsEveryAcceptedSpelling(t *testing.T) {
	v, _ := create(t, Options{})
	ctx := t.Context()
	h := add(t, v, Entry{Type: token.PHONE, Value: "1-202-555-0175"})
	scan := func(v *Vault, text string) []Spelling {
		t.Helper()
		found, err := v.ScanSpellings(ctx, text)
		require.NoError(t, err)
		return found
	}
	at := func(start, end int) Spelling { return Spelling{h, Span{start, end}} }

	require.Equal(t, []Spelling{at(5, 16)}, scan(v, "call 12025550175."))
	require.Equal(t, []Spelling{at(0, 12), at(1, 12)}, scan(v, "+12025550175"))
	require.Empty(t, scan(v, "call 12025550176 or 1.202.555.0175"))

	staged := v.Staged()
	got, err := staged.GetOrCreate(ctx, Entry{Type: token.PHONE, Value: "1.202.555.0175"})
	require.NoError(t, err)
	require.Equal(t, h, got)
	require.Equal(t, []Spelling{at(5, 19)}, scan(staged, "call 1.202.555.0175"))
	require.Empty(t, scan(v, "call 1.202.555.0175"))

	// A vault written before numeric forms were reserved has only the original.
	_, err = v.db.ExecContext(ctx, `DELETE FROM aliases WHERE digest=?`, v.digest(numberDomain, "12025550175"))
	require.NoError(t, err)
	require.Equal(t, []Spelling{at(5, 16)}, scan(v, "call 12025550175."))

	require.NoError(t, v.Delete(ctx, h))
	require.Empty(t, scan(v, "call 12025550175 or 1-202-555-0175"))
}

// Review R1-1: a numeric form whose digits a domestic phone reading would
// change still belongs to the value that reserved it, as SavedNumbers says.
func TestScanSpellingsOwnsNumericFormsByAlias(t *testing.T) {
	ctx := t.Context()
	for saved, form := range map[string]string{"+0.1234-5678": "0.12345678", "+01-202-555-0175": "012025550175"} {
		v, _ := create(t, Options{})
		h := add(t, v, Entry{Type: token.PHONE, Value: saved})
		owner, err := v.SavedNumbers(ctx)
		require.NoError(t, err)
		require.Equal(t, h, owner(form))
		found, err := v.ScanSpellings(ctx, "call "+form+" today")
		require.NoError(t, err)
		require.Equal(t, []Spelling{{h, Span{5, 5 + len(form)}}}, found)
	}
}
