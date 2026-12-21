package vault

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/keystore"
	"github.com/sleepycroc/igy/internal/token"
)

func fakeKeys() Keys {
	return Keys{Master: keystore.WrappingKey{1}, Recovery: keystore.WrappingKey{2}}
}

func create(t *testing.T, o Options) (*Vault, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vault.db")
	v, err := o.Create(t.Context(), path, fakeKeys())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, v.Close()) })
	return v, path
}

func add(t *testing.T, v *Vault, in Entry) string {
	t.Helper()
	handle, err := v.GetOrCreate(t.Context(), in)
	require.NoError(t, err)
	_, err = token.Parse(handle)
	require.NoError(t, err)
	return handle
}

// Both children finish opening their own connection before either writes.
func TestOneTokenAcrossProcessesAndGoroutines(t *testing.T) {
	if os.Getenv("IGY_TEST_VAULT_CHILD") == "1" {
		contend(t)
		return
	}
	v, path := create(t, Options{})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var children [2]struct {
		cmd    *exec.Cmd
		start  io.WriteCloser
		output *bufio.Reader
	}
	for i := range children {
		c := &children[i]
		c.cmd = exec.CommandContext(ctx, os.Args[0], "-test.run=^TestOneTokenAcrossProcessesAndGoroutines$")
		c.cmd.Dir = filepath.Dir(path)
		c.cmd.Env = append(os.Environ(), "IGY_TEST_VAULT_CHILD=1")
		c.cmd.Stderr = os.Stderr
		var err error
		c.start, err = c.cmd.StdinPipe()
		require.NoError(t, err)
		out, err := c.cmd.StdoutPipe()
		require.NoError(t, err)
		c.output = bufio.NewReader(out)
		require.NoError(t, c.cmd.Start())
		line, err := c.output.ReadString('\n')
		require.NoError(t, err)
		require.Equal(t, "ready\n", line)
	}
	for _, c := range children {
		require.NoError(t, c.start.Close())
	}
	for _, c := range children {
		out, err := io.ReadAll(c.output)
		require.NoError(t, err)
		require.NoError(t, c.cmd.Wait(), string(out))
	}
	list, err := v.List(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, token.PHONE, list[0].Type)
}

func contend(t *testing.T) {
	v, err := (Options{}).Open(t.Context(), "vault.db", fakeKeys().Master)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, v.Close()) })
	fmt.Println("ready")
	_, err = io.ReadAll(os.Stdin)
	require.NoError(t, err)
	var group sync.WaitGroup
	var handles [32]string
	var errs [32]error
	for i := range handles {
		group.Go(func() {
			values := [2]string{"010-0000-0000", "+82 10 0000 0000"}
			handles[i], errs[i] = v.GetOrCreate(t.Context(), Entry{Type: token.PHONE, Value: values[i%2]})
		})
	}
	group.Wait()
	list, err := v.List(t.Context())
	require.NoError(t, err)
	require.Len(t, list, 1)
	for i, h := range handles {
		require.NoError(t, errs[i])
		require.Equal(t, list[0].Token, h)
	}
}

func TestTokenCollisionRetriesWithoutOverwriting(t *testing.T) {
	v, _ := create(t, Options{})
	v.opts.Random = bytes.NewReader(append(make([]byte, 32), bytes.Repeat([]byte{1}, 16)...))
	first := add(t, v, Entry{Type: token.PW, Value: "fake-first"})
	second := add(t, v, Entry{Type: token.PW, Value: "fake-second"})
	require.NotEqual(t, first, second)
	r, err := v.Resolve(t.Context(), first)
	require.NoError(t, err)
	require.Equal(t, "fake-first", r.Value)
}
