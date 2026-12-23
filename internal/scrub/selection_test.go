package scrub

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

func TestScrubDiscoversAcrossSelectedFilesBeforeWriting(t *testing.T) {
	for _, harness := range []string{"claude", "codex"} {
		for _, detectFirst := range []bool{false, true} {
			for _, seeded := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/detectFirst=%t/seeded=%t", harness, detectFirst, seeded), func(t *testing.T) {
					checkSelection(t, harness, detectFirst, seeded)
				})
			}
		}
	}
}

func checkSelection(t *testing.T, harness string, detectFirst, seeded bool) {
	t.Helper()
	o, v := fixture(t)
	o.Offline = true
	copyValue := "user@example.org"
	var original string
	if seeded {
		h, err := v.GetOrCreate(t.Context(), vault.Entry{Type: token.EMAIL, Value: copyValue})
		require.NoError(t, err)
		original = h
		copyValue = "USER@example.org"
	}
	dir, pattern := "projects", "%d.jsonl"
	if harness == "codex" {
		dir, pattern = "sessions", "rollout-100%d-00000000-0000-0000-0000-00000000000%[1]d.jsonl"
	}
	dir = filepath.Join(o.Home, dir)
	require.NoError(t, os.MkdirAll(dir, 0o700))
	path := func(i int) string { return filepath.Join(dir, fmt.Sprintf(pattern, i)) }
	raw := []string{`{"text":"prior ...` + copyValue + `_backup"}`, `{"text":"use USER@example.org"}`}
	if detectFirst {
		raw[0], raw[1] = raw[1], raw[0]
	}
	for i, line := range raw {
		require.NoError(t, os.WriteFile(path(i), []byte(line+"\n"), 0o600))
	}
	r, err := o.Scrub(t.Context(), harness, "")
	require.NoError(t, err)
	require.Empty(t, r.Unscrubbed)
	h, err := v.Lookup(t.Context(), token.EMAIL, "USER@example.org")
	require.NoError(t, err)
	if seeded {
		require.Equal(t, original, h)
	}
	for i, line := range raw {
		want := strings.NewReplacer("USER@example.org", h, copyValue, h).Replace(line)
		require.Equal(t, want+"\n", string(data(t, path(i))))
	}
	require.Len(t, r.Changed, 2)
	again, err := o.Scrub(t.Context(), harness, "")
	require.NoError(t, err)
	require.Equal(t, Report{}, again)
}
