package vault

import (
	"testing"

	"github.com/stretchr/testify/require"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/sleepycroc/igy/internal/token"
)

func TestCrossTypeIdentityAndDeletion(t *testing.T) {
	for _, value := range []string{"demo-opaque-8234", " 'demo-opaque-8234' "} {
		t.Run(value, func(t *testing.T) {
			v, path := create(t, Options{})
			ctx := t.Context()
			other, err := (Options{}).Open(ctx, path, fakeKeys().Master)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, other.Close()) })
			pw := add(t, v, Entry{Type: token.PW, Value: value})
			key := add(t, other, Entry{Type: token.KEY, Value: value})
			require.NoError(t, v.Delete(ctx, pw))
			got, err := other.Resolve(ctx, key)
			require.NoError(t, err)
			require.Equal(t, Result{Status: Deleted}, got)
			require.Equal(t, pw, key)
			list, err := v.List(ctx)
			require.NoError(t, err)
			require.Len(t, list, 1)
			require.Equal(t, token.PW, list[0].Type)
		})
	}
}

func TestDeniedNormalizedReentry(t *testing.T) {
	for _, op := range []string{"Denied", "GetOrCreate"} {
		t.Run(op, func(t *testing.T) {
			v, _ := create(t, Options{})
			ctx := t.Context()
			const value = "demo-opaque-8234"
			h := add(t, v, Entry{Type: token.PW, Value: value})
			require.NoError(t, v.Delete(ctx, h))
			quoted := " '" + value + "' "
			if op == "Denied" {
				blocked, err := v.Denied(ctx, token.KEY, quoted)
				require.NoError(t, err)
				require.True(t, blocked)
			} else {
				handle, err := v.GetOrCreate(ctx, Entry{Type: token.KEY, Value: quoted})
				require.ErrorIs(t, err, ErrDenied)
				require.Empty(t, handle)
			}
			list, err := v.List(ctx)
			require.NoError(t, err)
			require.Len(t, list, 1)
			require.Equal(t, h, list[0].Token)
			require.False(t, list[0].DeletedAt.IsZero())
			blocked, err := v.Denied(ctx, token.PW, quoted)
			require.NoError(t, err)
			require.False(t, blocked)
		})
	}
}

func TestLookupUniqueRejectsDuplicateAcrossTokens(t *testing.T) {
	v, _ := create(t, Options{})
	first := add(t, v, Entry{Type: token.PW, Value: "fake-first"})
	second := add(t, v, Entry{Type: token.PW, Value: "fake-second"})
	_, err := v.db.ExecContext(t.Context(), `UPDATE entries SET lookup=(SELECT lookup FROM entries WHERE token=?) WHERE token=?`, first, second)
	var constraint *sqlite.Error
	require.ErrorAs(t, err, &constraint)
	require.Equal(t, sqlite3.SQLITE_CONSTRAINT_UNIQUE, constraint.Code())
}
