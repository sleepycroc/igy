//go:build e2e

// Package e2e_test drives the shipped CLI without inheriting user configuration.
package e2e_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type sandbox struct {
	binary, home, vault string
}

const fakeKey = "sk-proj-FAKEonlyForIGY"

func (s sandbox) add(t *testing.T) string {
	t.Helper()
	handle := s.run(t, fakeKey, "add", "--label", "openai test")
	require.Regexp(t, `^⟦KEY:openai_test_[a-z0-9]{4}[A-Z0-9_]⟧$`, handle)
	return handle
}

func list(t *testing.T, s sandbox) {
	handle := s.add(t)
	out := s.run(t, "", "list")
	require.Contains(t, out, handle)
	require.Contains(t, out, "openai test")
	require.NotContains(t, out, fakeKey)
}

func importEnv(t *testing.T, s sandbox) {
	path := filepath.Join(s.home, ".env")
	require.NoError(t, os.WriteFile(path, []byte("OPENAI_API_KEY="+fakeKey+"\n"), 0o600))
	out := s.run(t, "", "import", ".env")
	handle, ok := strings.CutPrefix(out, "OPENAI_API_KEY -> ")
	require.True(t, ok, out)
	require.Regexp(t, `^⟦KEY:[a-z0-9_]+[A-Z0-9_]⟧$`, handle)
	listing := s.run(t, "", "list")
	require.Contains(t, listing, handle)
	require.NotContains(t, out+listing, fakeKey)
}

func TestIGY(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "igy")
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	build := exec.CommandContext(ctx, "go", "build", "-o", binary, "../cmd/igy")
	out, err := build.CombinedOutput()
	require.NoError(t, err, "%s", out)

	for name, run := range map[string]func(*testing.T, sandbox){
		"list":   list,
		"import": importEnv,
		"proxy":  proxy,
		"hooks":  hooks,
		"mcp":    mcpServe,
	} {
		t.Run(name, func(t *testing.T) {
			s := sandbox{binary, t.TempDir(), t.TempDir()}
			s.run(t, "", "init")
			run(t, s)
		})
	}
}

func (s sandbox) command(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, s.binary, args...)
	cmd.Dir = s.home
	cmd.Env = []string{
		"HOME=" + s.home,
		"PATH=" + s.home,
		"IGY_HOME=" + s.vault,
		"IGY_MASTER_KEY=" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)),
	}
	return cmd
}

func (s sandbox) run(t *testing.T, input string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := s.command(ctx, args...)
	cmd.Stdin = strings.NewReader(input)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	require.NoError(t, err, "igy %v: %s", args, stderr.String())
	require.NotContains(t, stderr.String(), fakeKey)
	return strings.TrimSuffix(string(out), "\n")
}
