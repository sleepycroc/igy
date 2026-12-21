package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/adapter"
)

func (h testHarness) Configure(file adapter.File, route adapter.Route) ([]byte, error) {
	if filepath.Base(file.Path) == "provider" {
		return []byte(route.BaseURL + "\n" + route.Command), nil
	}
	if h.Capabilities.Restore == adapter.Proxy {
		return file.Data, nil
	}
	return append(file.Data, []byte("igy hook fake before\n")...), nil
}

func TestSetupIsIdempotentAndReversible(t *testing.T) {
	for _, tc := range []struct {
		boundary   adapter.Boundary
		mode, hook string
	}{
		{adapter.Hook, "mask-only", "igy hook fake before\n"},
		{adapter.Proxy, "restore", ""},
	} {
		t.Run(string(tc.boundary), func(t *testing.T) {
			h := fakeHarness(t)
			h.Capabilities.Restore = tc.boundary
			if tc.boundary == adapter.Proxy {
				h.Capabilities.Events = nil
			}
			home := os.Getenv("IGY_HOME")
			require.NoError(t, os.WriteFile(filepath.Join(home, "config.toml"), []byte("[proxy]\nlisten='127.0.0.1:18432'\n"), 0o600))
			files, err := h.ConfigPaths()
			require.NoError(t, err)
			const original = "# unrelated hook\r\n"
			require.NoError(t, os.WriteFile(files[0], []byte(original), 0o600))
			backup := filepath.Join(home, "fake.igy-backup.json")
			require.Contains(t, h.invoke(t, "", "setup", "--dry-run", "--harness", "fake"), "igy proxy --mode "+tc.mode)
			assertContents(t, files[0], original)
			require.NoFileExists(t, files[1])
			require.NoFileExists(t, backup)
			for range 2 {
				h.invoke(t, "", "setup")
				stat, statErr := os.Stat(backup)
				require.NoError(t, statErr)
				require.Equal(t, os.FileMode(0o600), stat.Mode().Perm())
				assertContents(t, files[0], original+tc.hook)
				assertContents(t, files[1], "http://127.0.0.1:18432\nigy proxy --mode "+tc.mode)
			}
			status := h.invoke(t, "", "status")
			require.NotContains(t, status, "not connected")
			require.Contains(t, status, "restore="+string(tc.boundary))
			h.invoke(t, "", "setup", "--remove", "--dry-run")
			assertContents(t, files[0], original+tc.hook)
			require.FileExists(t, files[1])
			for range 2 {
				h.invoke(t, "", "setup", "--harness", "fake", "--remove")
				assertContents(t, files[0], original)
				require.NoFileExists(t, files[1])
				require.NoFileExists(t, backup)
			}
			require.Contains(t, h.invoke(t, "", "status"), "not connected")
		})
	}
}

func assertContents(t *testing.T, path, want string) {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, want, string(data))
}

func TestSetupPreservesInterveningEdits(t *testing.T) {
	h := fakeHarness(t)
	h.invoke(t, "", "setup")
	files, err := h.ConfigPaths()
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(files[1], []byte("edited"), 0o600))
	require.Contains(t, h.invoke(t, "", "status"), "not connected")
	root := newRoot(adapter.Registry{h})
	root.SetErr(&bytes.Buffer{})
	root.SetArgs([]string{"setup", "--remove"})
	require.ErrorIs(t, root.ExecuteContext(t.Context()), adapter.ErrChanged)
	assertContents(t, files[1], "edited")
	require.FileExists(t, files[0])
}

func TestSetupRejectsHookRestoreWithoutDenial(t *testing.T) {
	h := fakeHarness(t)
	event := h.Capabilities.Events["before"]
	event.Block = nil
	h.Capabilities.Events["before"] = event
	root := newRoot(adapter.Registry{h})
	root.SetErr(&bytes.Buffer{})
	root.SetArgs([]string{"setup", "--harness", "fake"})
	require.ErrorIs(t, root.ExecuteContext(t.Context()), adapter.ErrDisconnected)
	files, err := os.ReadDir(os.Getenv("FAKE_HOME"))
	require.NoError(t, err)
	require.Empty(t, files)
}

func TestStatusCoversEveryRegisteredHarness(t *testing.T) {
	t.Setenv("IGY_HOME", t.TempDir())
	t.Setenv("PATH", t.TempDir())
	root := NewRootCommand()
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetArgs([]string{"status"})
	require.NoError(t, root.ExecuteContext(t.Context()))
	registry := harnesses()
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	require.Len(t, lines, len(registry))
	for i, h := range registry {
		require.True(t, strings.HasPrefix(lines[i], h.Profile().Name+":"))
		require.Contains(t, lines[i], "installed=false")
		require.Contains(t, lines[i], "not connected")
		require.Contains(t, lines[i], "tier=none")
		require.Contains(t, lines[i], "restore=none")
	}
}
