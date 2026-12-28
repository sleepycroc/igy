package vault

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/token"
)

func TestListMetadataReadsWithoutKeyAndWithoutWriting(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "vault.db")
	v, err := (Options{}).Create(ctx, path, fakeKeys())
	require.NoError(t, err)
	add(t, v, Entry{Type: token.KEY, Value: "sk-proj-FAKEmetadata0123456789", Label: "test"})
	gone := add(t, v, Entry{Type: token.EMAIL, Value: "fake.meta@example.invalid"})
	require.NoError(t, v.Delete(ctx, gone))
	want, err := v.List(ctx)
	require.NoError(t, err)
	require.NoError(t, v.Close())
	before, err := os.ReadFile(path)
	require.NoError(t, err)

	got, err := ListMetadata(ctx, path)
	require.NoError(t, err)
	require.Equal(t, want, got)
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, before, after)

	db, err := privateDB(ctx, path, true)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, "UPDATE header SET version=?", len(migrations)+1)
	require.NoError(t, err)
	require.NoError(t, db.Close())
	_, err = ListMetadata(ctx, path)
	require.ErrorIs(t, err, ErrSchema)
}
