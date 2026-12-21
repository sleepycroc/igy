//go:build darwin || linux

package wrap

import (
	"bytes"
	"context"
	"io"
	"os"
	"testing"
	"time"

	"github.com/creack/pty"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// The hook runs after the child has exited. Use it as a deterministic
// handoff point: later input is for the next reader, not the assistant.
type shellHandoff struct {
	slave *os.File
	state *unix.Termios
}

func (h *shellHandoff) AfterExit(context.Context, int) error {
	state, err := unix.IoctlGetTermios(int(h.slave.Fd()), getMode)
	if err != nil {
		return err
	}
	h.state = state
	return nil
}

func TestExitOnReleasedPrefixRestoresBeforeShellInput(t *testing.T) {
	r, w := runnerFixture(t)
	m, s, err := pty.Open()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, m.Close()); require.NoError(t, s.Close()) })
	before, err := unix.IoctlGetTermios(int(s.Fd()), getMode)
	require.NoError(t, err)
	h := &shellHandoff{slave: s}
	r.Input, r.Output, r.Notices, r.Hook = s, s, s, h
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan sessionExit, 1)
	go func() {
		code, runErr := r.Run(ctx, "/bin/sh", []string{"-c", `stty raw -echo; printf READY
			dd bs=1 count=2 of="$FAKE_RECORD" 2>/dev/null; exit 35`})
		done <- sessionExit{err: runErr, code: code}
	}()
	var ready [len(outerOn) + 5]byte
	_, err = io.ReadFull(m, ready[:])
	require.NoError(t, err)
	require.Equal(t, outerOn+"READY", string(ready[:]))
	_, err = io.WriteString(m, pasteStart[:2])
	require.NoError(t, err)
	select {
	case result := <-done:
		require.NoError(t, result.err)
		require.Equal(t, 35, result.code)
	case <-ctx.Done():
		t.Fatal("exit waited for the rest of an opener")
	}
	record, err := os.ReadFile(w.path)
	require.NoError(t, err)
	require.Equal(t, pasteStart[:2], string(record))
	require.Equal(t, outerOff, terminalBytes(t, m, 0))
	require.NotNil(t, h.state)
	h.state.Lflag &^= unix.PENDIN
	require.Equal(t, before, h.state)

	// The synthetic remainder is sent only after Run returned. The
	// restored canonical line discipline, not igy, now owns these bytes.
	later := pasteStart[2:] + fakeKey + pasteEnd + "\n"
	_, err = io.WriteString(m, later)
	require.NoError(t, err)
	require.NoError(t, readable(s))
	line := make([]byte, len(later))
	_, err = io.ReadFull(s, line)
	require.NoError(t, err)
	require.Equal(t, later, string(line))
}

func TestExitDiscardsHeldBurstAndOpener(t *testing.T) {
	r, _ := runnerFixture(t)
	var child bytes.Buffer
	s := inputStream{runner: r, dest: &child}
	require.NoError(t, s.write(t.Context(), []byte(fakeKey)))
	require.NoError(t, s.finish())
	require.Empty(t, child.Bytes())
	require.NoError(t, s.write(t.Context(), []byte(pasteStart[:2])))
	require.NoError(t, s.finish())
	require.Empty(t, child.Bytes())
}
