//go:build darwin || linux

package cli_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMaskUnitEarlierOperandsAndTranscriptFields(t *testing.T) {
	harness := filepath.Join(t.TempDir(), "harness")
	out, buildErr := exec.CommandContext(t.Context(), "go", "build", "-o", harness, "../wrap/testdata/harness").CombinedOutput()
	require.NoError(t, buildErr, string(out))
	t.Setenv("FAKE_EXIT", "0")
	t.Setenv("FAKE_TTY", "")
	for _, tc := range []struct{ kind, stored, variant string }{
		{"EMAIL", "user@example.org", "USER@example.org"},
		{"PHONE", "+82 10 1234 5678", "010-1234-5678"},
		{"PHONE", "1-202-555-0175", "+1202-5550175"},
		{"CARD", "4111 1111 1111 1111", "4111-1111-1111-1111"},
		{"RRN", "900101-1234567", "900101 1234567"},
	} {
		for _, surface := range []string{"argv", "claude", "codex"} {
			t.Run(surface+"/"+tc.variant, func(t *testing.T) {
				initialize(t)
				h := success(t, tc.stored, "add", "--type", tc.kind)
				early := "prior ..." + tc.variant + "_backup"
				late := "use " + tc.variant
				if surface == "argv" {
					record := filepath.Join(t.TempDir(), "argv")
					t.Setenv("FAKE_RECORD", record)
					success(t, "", "run", harness, early, late)
					got, readErr := os.ReadFile(record)
					require.NoError(t, readErr)
					require.Equal(t, "prior ..."+h+"_backup\x00use "+h, string(got))
					return
				}
				home := t.TempDir()
				dir, name := "projects", "sample.jsonl"
				if surface == "codex" {
					t.Setenv("CODEX_HOME", home)
					dir, name = "sessions", "rollout-1000-00000000-0000-0000-0000-000000000001.jsonl"
				} else {
					t.Setenv("CLAUDE_CONFIG_DIR", home)
				}
				require.NoError(t, os.MkdirAll(filepath.Join(home, dir), 0o700))
				path := filepath.Join(home, dir, name)
				raw := fmt.Sprintf("{\"previous\":%q}\n{\"message\":{\"content\":[{\"text\":%q},{\"text\":%q}]}}\n", early, early, late)
				require.NoError(t, os.WriteFile(path, []byte(raw), 0o600))
				require.Contains(t, success(t, "", "scrub", surface, "--offline"), "changed")
				got, err := os.ReadFile(path)
				require.NoError(t, err)
				require.Equal(t, strings.ReplaceAll(raw, tc.variant, h), string(got))
				require.Empty(t, success(t, "", "scrub", surface, "--offline"))
				again, err := os.ReadFile(path)
				require.NoError(t, err)
				require.Equal(t, got, again)
			})
		}
	}
}
