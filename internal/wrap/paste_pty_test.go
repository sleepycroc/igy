//go:build darwin || linux

package wrap

import (
	"bytes"
	"context"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/creack/pty"
	"github.com/stretchr/testify/require"
)

// Signal only once the terminal or notice actually contains the marker.
type recording struct {
	ready  chan struct{}
	marker string
	bytes.Buffer
}

func (r *recording) Write(p []byte) (int, error) {
	n, err := r.Buffer.Write(p)
	select {
	case <-r.ready:
	default:
		if strings.Contains(r.String(), r.marker) {
			close(r.ready)
		}
	}
	return n, err
}

type shellLine struct{ master *os.File }

func (q shellLine) AfterExit(context.Context, int) error {
	// The first shell input must survive even if the hook is still running.
	_, err := io.WriteString(q.master, "next\n")
	return err
}

func TestRejectedPasteDoesNotReachChildOrRestoredTerminal(t *testing.T) {
	r, _ := runnerFixture(t)
	master, slave, err := pty.Open()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, master.Close()); require.NoError(t, slave.Close()) })
	out := &recording{ready: make(chan struct{}), marker: "ready"}
	notices := &recording{ready: make(chan struct{}), marker: "discard"}
	r.Input, r.Output, r.Notices = slave, out, notices
	r.MaxPasteBytes, r.Hook = 32, shellLine{master}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		// Read the two markers and the eleven bytes of subsequent typing.
		_, runErr := r.Run(ctx, "/bin/sh", []string{"-c", `stty raw -echo; printf '\033[?2004hready'; exec dd bs=1 count=23 2>/dev/null`})
		done <- runErr
	}()
	await := func(ch <-chan struct{}) {
		select {
		case <-ch:
		case runErr := <-done:
			t.Fatalf("session exited before acknowledgement: %v", runErr)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	await(out.ready)
	_, err = io.WriteString(master, pasteStart+strings.Repeat("a", 33))
	require.NoError(t, err)
	await(notices.ready)
	const keys = "다음\x1b[A\x01\r"
	_, err = io.WriteString(master, fakeKey+pasteEnd+keys)
	require.NoError(t, err)
	select {
	case err = <-done:
		require.NoError(t, err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	require.Equal(t, "ready"+pasteStart+pasteEnd+keys, out.String())
	require.NotContains(t, notices.String(), fakeKey)
	// The first new canonical line and its echo must contain only new
	// input, not queued rejected bytes or a re-echoed paste suffix.
	require.NoError(t, readable(slave))
	var line [5]byte
	_, err = io.ReadFull(slave, line[:])
	require.NoError(t, err)
	require.Equal(t, "next\n", string(line[:]))
	var echo [len(outerOn) + len(outerOff) + 6]byte
	_, err = io.ReadFull(master, echo[:])
	require.NoError(t, err)
	require.Equal(t, outerOn+outerOff+"next\r\n", string(echo[:]))
}

func TestExitDuringPasteDiscardsAndNotifies(t *testing.T) {
	r, _ := runnerFixture(t)
	master, slave, err := pty.Open()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, master.Close()); require.NoError(t, slave.Close()) })
	out := &recording{ready: make(chan struct{}), marker: "ready"}
	notices := &recording{ready: make(chan struct{}), marker: "discard"}
	r.Input, r.Output, r.Notices, r.Hook = slave, out, notices, nil
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		// Consume just the six-byte opener and exit without a closing delimiter.
		_, runErr := r.Run(ctx, "/bin/sh", []string{"-c", `stty raw -echo; printf '\033[?2004hready'; dd bs=1 count=6 2>/dev/null`})
		done <- runErr
	}()
	select {
	case <-out.ready:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	_, err = io.WriteString(master, pasteStart+"pending")
	require.NoError(t, err)
	select {
	case <-notices.ready:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	// After child exit neither a closing marker nor a second Ctrl-C is needed.
	select {
	case err = <-done:
		require.NoError(t, err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	require.Equal(t, "ready"+pasteStart, out.String())
	require.Contains(t, notices.String(), "discard")
	require.NotContains(t, notices.String(), "pending")
}

func TestCancelAfterLimitDoesNotReclassifyPasteTail(t *testing.T) {
	var dest, notices bytes.Buffer
	s := inputStream{runner: &Runner{Notices: &notices, MaxPasteBytes: 4}, dest: &dest}
	s.requested.Store(true)
	require.NoError(t, s.write(t.Context(), []byte(pasteStart+"12345\x03pending\x04\r")))
	require.Equal(t, pasteStart+pasteEnd+"\x03\x04\r", dest.String())
	require.ErrorIs(t, s.write(t.Context(), []byte{3}), errPasteCancelled)
}
