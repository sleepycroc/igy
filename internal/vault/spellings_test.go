package vault

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/token"
)

func TestSpellingIndexIncludesOnlyExplicitAdditions(t *testing.T) {
	v, path := create(t, Options{})
	ctx := t.Context()
	original := Entry{Type: token.PHONE, Value: "1-202-555-0175"}
	alt := Entry{Type: token.PHONE, Value: "1.202.555.0175"}
	h, err := v.Register(ctx, original)
	require.NoError(t, err)
	staged := v.Staged()
	got, err := staged.GetOrCreate(ctx, alt)
	require.NoError(t, err)
	require.Equal(t, h, got)
	require.NoError(t, staged.Commit(ctx))
	index, err := v.AddedSpellings(ctx)
	require.NoError(t, err)
	require.Nil(t, index)
	got, err = v.Register(ctx, alt)
	require.NoError(t, err)
	require.Equal(t, h, got)
	other, err := (Options{}).Open(ctx, path, fakeKeys().Master)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, other.Close()) })
	index, err = other.AddedSpellings(ctx)
	require.NoError(t, err)
	require.NotNil(t, index)
	hits, err := index.Scan("call 1.202.555.0175; 12025550175 +12025550175 1-202-555-0175 1.202.555.0176")
	require.NoError(t, err)
	require.Equal(t, []Spelling{{h, Span{5, 19}}}, hits)
	require.NoError(t, v.Delete(ctx, h))
	index, err = other.AddedSpellings(ctx)
	require.NoError(t, err)
	require.Nil(t, index)
}

func TestOriginalNumericFormsStayOnNumberPath(t *testing.T) {
	ctx := t.Context()
	for saved, form := range map[string]string{"+0.1234-5678": "0.12345678", "+01-202-555-0175": "012025550175"} {
		v, _ := create(t, Options{})
		h := add(t, v, Entry{Type: token.PHONE, Value: saved})
		for range 2 {
			owner, err := v.SavedNumbers(ctx)
			require.NoError(t, err)
			require.Equal(t, h, owner(form))
			index, err := v.AddedSpellings(ctx)
			require.NoError(t, err)
			require.Nil(t, index)
			// Also check a store predating #49's numeric reservation.
			_, err = v.db.ExecContext(ctx, `DELETE FROM aliases WHERE digest=?`, v.digest(numberDomain, form))
			require.NoError(t, err)
		}
	}
}
