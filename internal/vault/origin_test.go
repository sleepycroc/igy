package vault

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/token"
)

func TestContextOriginMigration(t *testing.T) {
	ctx := t.Context()
	v, path := create(t, Options{})
	old := add(t, v, Entry{Type: token.PW, Value: "tru"})
	// Recreate the previous on-disk shape, retaining a sealed entry and
	// its aliases. Open must migrate without reclassifying the owner.
	_, err := v.db.ExecContext(ctx, `ALTER TABLE entries DROP COLUMN contextual; UPDATE header SET version=1`)
	require.NoError(t, err)
	require.NoError(t, v.Close())
	migrated, err := (Options{}).Open(ctx, path, fakeKeys().Master)
	require.NoError(t, err)
	defer func() { require.NoError(t, migrated.Close()) }()
	stage := migrated.Staged()
	again, err := stage.MaskOwner(ctx, Entry{Type: token.PW, Value: "tru", Contextual: true})
	require.NoError(t, err)
	require.Equal(t, old, again)
	fresh, err := stage.MaskOwner(ctx, Entry{Type: token.PW, Value: "bash", Contextual: true})
	require.NoError(t, err)
	check := func(store *Vault) {
		list, listErr := store.List(ctx)
		require.NoError(t, listErr)
		origins := make(map[string]bool)
		for _, m := range list {
			origins[m.Token] = m.Contextual
		}
		require.Equal(t, map[string]bool{old: false, fresh: true}, origins)
	}
	check(stage)
	require.NoError(t, stage.Commit(ctx))
	owner, err := migrated.GetOrCreate(ctx, Entry{Type: token.PW, Value: "bash"})
	require.NoError(t, err)
	require.Equal(t, fresh, owner)
	check(migrated)
}
