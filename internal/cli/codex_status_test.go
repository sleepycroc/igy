package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCodexStatusWarnsAboutBothTerminalStreams(t *testing.T) {
	codexEnv(t)
	igy(t, "", "setup", "--harness", "codex")
	t.Setenv("PATH", filepath.Join(os.Getenv("CODEX_HOME"), "igy-bin"))
	for line := range strings.SplitSeq(igy(t, "", "status"), "\n") {
		if strings.HasPrefix(line, "codex:") {
			require.Contains(t, line, "wrapper=on")
			require.Contains(t, line, "stdout")
			require.Contains(t, line, "stderr")
			require.Contains(t, line, "restored commands")
			require.Contains(t, line, "raw tool output")
			require.Contains(t, line, "SQLite/WAL")
			require.Contains(t, line, "fail open")
			return
		}
	}
	t.Fatal("missing Codex status")
}
