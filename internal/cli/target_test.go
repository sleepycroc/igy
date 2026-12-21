package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/adapter"
)

func TestRemovalRejectsReplacedTargetAndKeepsBackup(t *testing.T) {
	for _, kind := range []string{"redirect", "directory", "file"} {
		t.Run(kind, func(t *testing.T) {
			h := fakeHarness(t)
			dir := filepath.Join(t.TempDir(), "profile")
			t.Setenv("FAKE_HOME", dir)
			require.NoError(t, os.Mkdir(dir, 0o700))
			files, err := h.ConfigPaths()
			require.NoError(t, err)
			const original = "fake-private-provider-A"
			require.NoError(t, os.WriteFile(files[1], []byte(original), 0o600))
			h.invoke(t, "", "setup")
			installed, err := os.ReadFile(files[1])
			require.NoError(t, err)
			journal := filepath.Join(os.Getenv("IGY_HOME"), "fake.igy-backup.json")
			saved, err := os.ReadFile(journal)
			require.NoError(t, err)

			moved := dir
			if kind == "file" {
				moved = files[1]
			}
			require.NoError(t, os.Rename(moved, moved+".old"))
			switch kind {
			case "redirect":
				require.NoError(t, os.Symlink(t.TempDir(), dir))
			case "directory":
				require.NoError(t, os.Mkdir(dir, 0o700))
				for _, path := range files {
					require.NoError(t, os.Link(filepath.Join(dir+".old", filepath.Base(path)), path))
				}
			}
			if kind != "directory" {
				require.NoError(t, os.WriteFile(files[1], installed, 0o600))
			}

			cmd := newRoot(adapter.Registry{h})
			cmd.SetArgs([]string{"setup", "--remove"})
			cmd.SetErr(&bytes.Buffer{})
			require.ErrorIs(t, cmd.ExecuteContext(t.Context()), adapter.ErrChanged)
			assertContents(t, files[1], string(installed))
			assertContents(t, journal, string(saved))
			if kind != "redirect" {
				require.FileExists(t, files[0])
			}
			require.Contains(t, h.invoke(t, "", "status"), "not connected")

			require.NoError(t, os.Rename(moved, moved+".other"))
			require.NoError(t, os.Rename(moved+".old", moved))
			h.invoke(t, "", "setup", "--remove")
			assertContents(t, files[1], original)
			require.NoFileExists(t, files[0])
			require.NoFileExists(t, journal)
		})
	}
}
