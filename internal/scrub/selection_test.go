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
			t.Run(fmt.Sprintf("%s/detectFirst=%t", harness, detectFirst), func(t *testing.T) {
				o, v := fixture(t)
				o.Offline = true
				h, err := v.GetOrCreate(t.Context(), vault.Entry{Type: token.EMAIL, Value: "user@example.org"})
				require.NoError(t, err)
				dir, pattern := "projects", "%d.jsonl"
				if harness == "codex" {
					dir, pattern = "sessions", "rollout-100%d-00000000-0000-0000-0000-00000000000%[1]d.jsonl"
				}
				dir = filepath.Join(o.Home, dir)
				require.NoError(t, os.MkdirAll(dir, 0o700))
				path := func(i int) string { return filepath.Join(dir, fmt.Sprintf(pattern, i)) }
				raw := []string{`{"text":"prior ...USER@example.org_backup"}`, `{"text":"use USER@example.org"}`}
				if detectFirst {
					raw[0], raw[1] = raw[1], raw[0]
				}
				for i, line := range raw {
					require.NoError(t, os.WriteFile(path(i), []byte(line+"\n"), 0o600))
				}
				r, err := o.Scrub(t.Context(), harness, "")
				require.NoError(t, err)
				require.Empty(t, r.Unscrubbed)
				for i, line := range raw {
					require.Equal(t, strings.ReplaceAll(line, "USER@example.org", h)+"\n", string(data(t, path(i))))
				}
				require.Len(t, r.Changed, 2)
				again, err := o.Scrub(t.Context(), harness, "")
				require.NoError(t, err)
				require.Equal(t, Report{}, again)
			})
		}
	}
}
