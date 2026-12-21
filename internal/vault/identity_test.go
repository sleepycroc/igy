package vault

import (
	"crypto/rand"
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

func TestUpgradeIndexesLiveOriginalsAndRetiresLegacyDuplicates(t *testing.T) {
	for _, deleted := range []bool{false, true} {
		v, path := create(t, Options{})
		ctx := t.Context()
		const value = "fake-legacy"
		first := add(t, v, Entry{Type: token.PW, Value: value})
		if deleted {
			require.NoError(t, v.Delete(ctx, first))
		}
		// Reproduce v1's schema and independently encrypted second classification.
		_, err := v.db.ExecContext(ctx, `DROP INDEX entries_exact; ALTER TABLE entries DROP COLUMN exact;
			UPDATE header SET version=1`)
		require.NoError(t, err)
		key, err := token.Generate(token.KEY, "", rand.Reader)
		require.NoError(t, err)
		second := token.Format(key)
		nonce := make([]byte, v.aead.NonceSize())
		_, err = rand.Read(nonce)
		require.NoError(t, err)
		sealed := v.aead.Seal(nonce, nonce, []byte(value), []byte(second))
		_, err = v.db.ExecContext(ctx, `INSERT INTO entries(token,kind,lookup,sealed,provider,evidence,label,created)
			VALUES(?,?,?,?,?,?,?,?)`, second, token.KEY, v.digest("KEY", value), sealed, "", "", "", v.now())
		require.NoError(t, err)
		require.NoError(t, v.Close())
		upgraded, err := (Options{}).Open(ctx, path, fakeKeys().Master)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, upgraded.Close()) })
		r, err := upgraded.Resolve(ctx, second)
		require.NoError(t, err)
		require.Equal(t, Deleted, r.Status)
		if !deleted {
			require.Equal(t, first, add(t, upgraded, Entry{Type: token.KEY, Value: value}))
			require.NoError(t, upgraded.Delete(ctx, first))
		}
		_, err = upgraded.GetOrCreate(ctx, Entry{Type: token.NAME, Value: value})
		require.ErrorIs(t, err, ErrDenied)
	}
}
