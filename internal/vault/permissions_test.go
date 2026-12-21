package vault

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/token"
)

func copiedVault(t *testing.T) string {
	t.Helper()
	v, path := create(t, Options{})
	add(t, v, Entry{Type: token.PW, Value: "fake-copy"})
	require.NoError(t, v.Close())
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	dst := filepath.Join(t.TempDir(), "copied.db")
	require.NoError(t, os.WriteFile(dst, data, 0o600))
	require.NoError(t, os.Chmod(dst, 0o644))
	return dst
}

func TestCopiedVaultPrivateBeforeHeaderAndWrite(t *testing.T) {
	for _, stage := range []string{"ReadHeader", "Open"} {
		t.Run(stage, func(t *testing.T) {
			path := copiedVault(t)
			ctx := t.Context()
			_, err := ReadHeader(ctx, path)
			require.NoError(t, err)
			if stage == "Open" {
				for _, suffix := range []string{"", "-wal", "-shm"} {
					f, e := os.OpenFile(path+suffix, os.O_CREATE|os.O_WRONLY, 0o600)
					require.NoError(t, e)
					require.NoError(t, f.Close())
					require.NoError(t, os.Chmod(path+suffix, 0o644))
				}
				v, e := (Options{}).Open(ctx, path, fakeKeys().Master)
				require.NoError(t, e)
				t.Cleanup(func() { require.NoError(t, v.Close()) })
				add(t, v, Entry{Type: token.PW, Value: "fake-write"})
			}
			for _, suffix := range []string{"-shm", "-wal", ""} {
				info, e := os.Stat(path + suffix)
				if stage == "ReadHeader" && suffix != "" && os.IsNotExist(e) {
					continue
				}
				require.NoError(t, e)
				t.Logf("db%s: %04o", suffix, info.Mode().Perm())
				require.Equal(t, os.FileMode(0o600), info.Mode().Perm(), suffix)
			}
		})
	}
}

func TestHeaderRejectsLinkedSidecarsWithoutChangingTarget(t *testing.T) {
	for _, suffix := range []string{"-wal", "-shm"} {
		path := copiedVault(t)
		target := filepath.Join(t.TempDir(), "unrelated")
		require.NoError(t, os.WriteFile(target, []byte("untouched"), 0o600))
		require.NoError(t, os.Chmod(target, 0o644))
		require.NoError(t, os.Symlink(target, path+suffix))
		_, err := ReadHeader(t.Context(), path)
		require.ErrorIs(t, err, ErrSchema)
		info, err := os.Stat(target)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o644), info.Mode().Perm())
	}
}

func TestImportPreservesSourcePermissions(t *testing.T) {
	source := copiedVault(t)
	dst := filepath.Join(t.TempDir(), "private.db")
	require.NoError(t, Import(t.Context(), source, dst))
	for path, want := range map[string]os.FileMode{
		source: 0o644, dst: 0o600, source + "-wal": 0o600, source + "-shm": 0o600,
	} {
		info, err := os.Stat(path)
		require.NoError(t, err)
		t.Logf("%s: %04o", filepath.Base(path), info.Mode().Perm())
		require.Equal(t, want, info.Mode().Perm())
	}
}
