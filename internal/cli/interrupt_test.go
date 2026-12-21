//go:build unix

package cli_test

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zalando/go-keyring"

	"github.com/sleepycroc/igy/internal/cli"
)

// End each prompt's input separately. Notify the parent only once the
// command is actually reading its fallback passphrase.
type promptInput struct {
	in         *bufio.Reader
	recovering bool
}

func (p *promptInput) Read(b []byte) (int, error) {
	if p.recovering {
		p.recovering = false
		line, err := p.in.ReadString('\n')
		if err != nil {
			return 0, err
		}
		return copy(b, line), io.EOF
	}
	if _, err := io.WriteString(os.Stderr, "waiting for passphrase\n"); err != nil {
		return 0, err
	}
	return p.in.Read(b)
}

func TestInterruptedFallback(t *testing.T) {
	if action := os.Getenv("IGY_TEST_FALLBACK_CHILD"); action != "" {
		keyring.MockInitWithError(errors.New("no OS store"))
		require.NoError(t, os.Unsetenv("IGY_MASTER_KEY"))
		cmd := cli.NewRootCommand()
		cmd.SetIn(&promptInput{in: bufio.NewReader(os.Stdin), recovering: action == "recover"})
		cmd.SetArgs([]string{action})
		require.NoError(t, cmd.ExecuteContext(t.Context()))
		return
	}
	t.Run("recover", func(t *testing.T) {
		recovery := initialize(t)
		token := success(t, "fake@example.org", "add")
		interruptFallback(t, "recover", recovery)
		old := execute(t, "", "list")
		assert.NoError(t, old.err)
		assert.Contains(t, old.out, token)
		master(t, 2)
		success(t, recovery, "recover")
		require.Contains(t, success(t, "", "list"), token)
	})
	t.Run("init", func(t *testing.T) {
		t.Setenv("IGY_HOME", t.TempDir())
		master(t, 1)
		interruptFallback(t, "init", "")
		success(t, "", "init")
		require.JSONEq(t, "[]", success(t, "", "list", "--json"))
	})
}

func interruptFallback(t *testing.T, action, recovery string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestInterruptedFallback$")
	child.Env = append(os.Environ(), "IGY_TEST_FALLBACK_CHILD="+action)
	input, err := child.StdinPipe()
	require.NoError(t, err)
	diagnostics, err := child.StderrPipe()
	require.NoError(t, err)
	require.NoError(t, child.Start())
	if recovery != "" {
		_, err = io.WriteString(input, recovery+"\n")
		require.NoError(t, err)
	}
	lines := bufio.NewScanner(diagnostics)
	for lines.Scan() {
		if strings.HasSuffix(lines.Text(), "waiting for passphrase") {
			contender := execute(t, recovery, action)
			assert.ErrorIs(t, contender.err, syscall.EWOULDBLOCK)
			require.NoError(t, child.Process.Signal(os.Interrupt))
			break
		}
	}
	require.NoError(t, lines.Err())
	var exit *exec.ExitError
	require.ErrorAs(t, child.Wait(), &exit)
	status, ok := exit.Sys().(syscall.WaitStatus)
	require.True(t, ok)
	require.Equal(t, syscall.SIGINT, status.Signal())
}
