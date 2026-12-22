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
	phone := func(start, end int) Spelling { return Spelling{token.PHONE, Span{start, end}} }

	require.Equal(t, []Spelling{phone(5, 16)}, scan(v, "call 12025550175."))
	require.Equal(t, []Spelling{phone(0, 12), phone(1, 12)}, scan(v, "+12025550175"))
	require.Empty(t, scan(v, "call 12025550176 or 1.202.555.0175"))

	staged := v.Staged()
	got, err := staged.GetOrCreate(ctx, Entry{Type: token.PHONE, Value: "1.202.555.0175"})
	require.NoError(t, err)
	require.Equal(t, h, got)
	require.Equal(t, []Spelling{phone(5, 19)}, scan(staged, "call 1.202.555.0175"))
	require.Empty(t, scan(v, "call 1.202.555.0175"))

	// A vault written before numeric forms were reserved has only the original.
	_, err = v.db.ExecContext(ctx, `DELETE FROM aliases WHERE digest=?`, v.digest(numberDomain, "12025550175"))
	require.NoError(t, err)
	require.Equal(t, []Spelling{phone(5, 16)}, scan(v, "call 12025550175."))

	require.NoError(t, v.Delete(ctx, h))
	require.Empty(t, scan(v, "call 12025550175 or 1-202-555-0175"))
}
