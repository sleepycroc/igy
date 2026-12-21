package vault

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/keystore"
	"github.com/sleepycroc/igy/internal/token"
)

func TestRecoverReplacesMasterAndPreservesEntries(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "vault ?#.db")
	o := Options{}
	keys := fakeKeys()
	params, err := keystore.NewParams(rand.Reader)
	require.NoError(t, err)
	keys.Params = &params
	keys.Master, err = params.Derive([]byte("fake passphrase"))
	require.NoError(t, err)
	v, err := o.Create(ctx, path, keys)
	require.NoError(t, err)
	handle := add(t, v, Entry{Type: token.NAME, Value: "Fake Name"})
	require.NoError(t, v.Close())
	header, err := ReadHeader(ctx, path)
	require.NoError(t, err)
	require.Equal(t, keys.Params, header.Params)
	newKeys := fakeKeys()
	var wrong *keystore.WrongKeyError
	_, err = o.Open(ctx, path, newKeys.Master)
	require.ErrorAs(t, err, &wrong)
	bad := newKeys
	bad.Recovery[1] = 5
	require.ErrorAs(t, o.Recover(ctx, path, bad), &wrong)
	require.NoError(t, o.Recover(ctx, path, newKeys))
	_, err = o.Open(ctx, path, keys.Master)
	require.ErrorAs(t, err, &wrong)
	after, err := ReadHeader(ctx, path)
	require.NoError(t, err)
	require.Nil(t, after.Params)
	require.Equal(t, header.ID, after.ID)
	recovered, err := o.Open(ctx, path, newKeys.Master)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, recovered.Close()) })
	r, err := recovered.Resolve(ctx, handle)
	require.NoError(t, err)
	require.Equal(t, Result{Status: Live, Value: "Fake Name"}, r)
}

func TestNoticesAndIgnoresAcrossHandles(t *testing.T) {
	v, path := create(t, Options{})
	ctx := t.Context()
	other, err := (Options{}).Open(ctx, path, fakeKeys().Master)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, other.Close()) })
	h := add(t, v, Entry{Type: token.EMAIL, Value: "Fake@example.invalid"})
	require.NoError(t, v.Ignore(ctx, token.EMAIL, "fake@example.invalid"))
	ignored, err := other.Ignored(ctx, token.EMAIL, "Fake@example.invalid")
	require.NoError(t, err)
	require.True(t, ignored)
	ignored, err = other.Ignored(ctx, token.PW, "Fake@example.invalid")
	require.NoError(t, err)
	require.False(t, ignored)
	for _, tt := range []struct {
		db            *Vault
		session, kind string
		want          bool
	}{
		{v, "one", "masked", true},
		{other, "one", "masked", false},
		{other, "one", "info", true},
		{other, "two", "masked", true},
		{v, "", "masked", true},
		{other, "", "masked", true},
	} {
		first, e := tt.db.FirstNotice(ctx, Notice{Session: tt.session, Kind: tt.kind, Token: h})
		require.NoError(t, e)
		require.Equal(t, tt.want, first)
	}
}

func TestSnapshotKeepsEveryTokenAndTombstone(t *testing.T) {
	ctx := t.Context()
	v, path := create(t, Options{})
	first := add(t, v, Entry{Type: token.PW, Value: "fake-before"})
	second := add(t, v, Entry{Type: token.KEY, Value: "fake-key"})
	dead := add(t, v, Entry{Type: token.NAME, Value: "Fake Deleted"})
	require.NoError(t, v.Delete(ctx, dead))
	want, err := v.List(ctx)
	require.NoError(t, err)
	dir := t.TempDir()
	export := filepath.Join(dir, "export.db")
	dest := filepath.Join(dir, "restored.db")
	require.NoError(t, v.Export(ctx, export))
	require.NoError(t, v.Delete(ctx, first))
	require.ErrorIs(t, Import(ctx, export, path), os.ErrExist)
	require.NoError(t, Import(ctx, export, dest))
	copyDB, err := (Options{}).Open(ctx, dest, fakeKeys().Master)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, copyDB.Close()) })
	got, err := copyDB.List(ctx)
	require.NoError(t, err)
	require.Equal(t, want, got)
	for h, expected := range map[string]Result{
		first: {Status: Live, Value: "fake-before"}, second: {Status: Live, Value: "fake-key"}, dead: {Status: Deleted},
	} {
		r, e := copyDB.Resolve(ctx, h)
		require.NoError(t, e)
		require.Equal(t, expected, r)
	}
	spans, err := copyDB.ScanDenied(ctx, "!Fake Deleted!")
	require.NoError(t, err)
	require.Equal(t, []Span{{1, 13}}, spans)
	files, err := filepath.Glob(filepath.Join(dir, ".igy-*"))
	require.NoError(t, err)
	require.Empty(t, files)
}
