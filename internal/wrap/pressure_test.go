//go:build darwin || linux

package wrap

import (
	"context"
	"io"
	"os"
	"testing"
	"time"

	"github.com/creack/pty"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

const burst = `head -c 1048576 /dev/zero; `

type sessionExit struct {
	err  error
	code int
}

// A side channel lets the harness confirm its burst has finished without
// requiring the driver to read even one byte of the outer terminal.
func pressureSession(t *testing.T, script string) (*os.File, <-chan sessionExit) {
	t.Helper()
	r, w := runnerFixture(t)
	m, s, err := pty.Open()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, m.Close()); require.NoError(t, s.Close()) })
	path := w.path + ".fifo"
	require.NoError(t, unix.Mkfifo(path, 0o600))
	ack, err := os.OpenFile(path, os.O_RDWR|unix.O_NONBLOCK, 0)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, ack.Close()) })
	// Mirror the inherited descriptor used by the CLI. os.OpenFile's
	// runtime poller otherwise changes the blocking mode on calls to Fd.
	fd, err := unix.Dup(int(s.Fd()))
	require.NoError(t, err)
	unix.CloseOnExec(fd)
	tty := os.NewFile(uintptr(fd), "inherited tty")
	t.Cleanup(func() { require.NoError(t, tty.Close()) })
	r.Input, r.Output, r.Notices, r.Hook = tty, tty, tty, nil
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	t.Cleanup(cancel)
	done := make(chan sessionExit, 1)
	go func() {
		code, runErr := r.Run(ctx, "/bin/sh", []string{"-c", "stty raw -echo; " + script})
		done <- sessionExit{err: runErr, code: code}
	}()
	require.NoError(t, readable(ack))
	return m, done
}

func TestDoubleInterruptWithUnreadNotices(t *testing.T) {
	m, done := pressureSession(t, burst+`printf A > "$FAKE_RECORD.fifo"; exec cat > "$FAKE_RECORD"`)
	_, err := io.WriteString(m, pasteStart+fakeKey+"\x03\x03")
	require.NoError(t, err)
	result := <-done
	require.ErrorIs(t, result.err, errPasteCancelled)
}
