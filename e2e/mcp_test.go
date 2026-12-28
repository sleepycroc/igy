//go:build e2e

package e2e_test

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func mcpServe(t *testing.T, s sandbox) {
	handle := s.add(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := s.command(ctx, "mcp")
	// The listing must not need any way to unlock the vault.
	cmd.Env = slices.DeleteFunc(cmd.Env, func(kv string) bool { return strings.HasPrefix(kv, "IGY_MASTER_KEY=") })
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	require.NoError(t, cmd.Start())
	lines := bufio.NewScanner(stdout)
	exchange := func(request string) string {
		t.Helper()
		_, err := io.WriteString(stdin, request+"\n")
		require.NoError(t, err)
		require.True(t, lines.Scan(), "no response: %v", lines.Err())
		return lines.Text()
	}

	init := exchange(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	require.Contains(t, init, `"protocolVersion":"2025-06-18"`)
	noSockets(t, cmd.Process.Pid)
	tools := exchange(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	require.Contains(t, tools, `"name":"list_tokens"`)
	listing := exchange(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_tokens"}}`)
	require.Contains(t, listing, handle)
	require.Contains(t, listing, `"label":"openai test"`)
	require.Contains(t, listing, `"state":"live"`)
	noSockets(t, cmd.Process.Pid)

	require.NoError(t, stdin.Close())
	require.NoError(t, cmd.Wait(), stderr.String())
	require.NotContains(t, init+tools+listing+stderr.String(), fakeKey)
}

// noSockets proves the live server process holds no network or Unix-domain
// socket: it talks to its client only through stdin and stdout.
func noSockets(t *testing.T, pid int) {
	t.Helper()
	ctx := t.Context()
	lsof, err := exec.LookPath("lsof")
	require.NoError(t, err, "lsof is required to prove the MCP server opens no sockets")
	p := strconv.Itoa(pid)
	visible, err := exec.CommandContext(ctx, lsof, "-a", "-p", p, "-d", "0,1,2").Output()
	require.NoError(t, err)
	require.Contains(t, string(visible), p)
	for _, kind := range []string{"-i", "-U"} {
		out, err := exec.CommandContext(ctx, lsof, "-a", "-n", "-P", "-p", p, kind).Output()
		var exit *exec.ExitError
		noMatch := err == nil || errors.As(err, &exit) && exit.ExitCode() == 1
		require.True(t, noMatch, "lsof %s: %v %s", kind, err, out)
		require.Empty(t, strings.TrimSpace(string(out)))
	}
}
