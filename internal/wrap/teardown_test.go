//go:build darwin || linux

package wrap

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/creack/pty"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func readable(f *os.File) error {
	fds := []unix.PollFd{{Fd: int32(f.Fd()), Events: unix.POLLIN}}
	for {
		n, err := unix.Poll(fds, 5000)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err == nil && n == 0 {
			return os.ErrDeadlineExceeded
		}
		return err
	}
}

func writePasteTail(m *os.File, sustained bool) error {
	block := strings.Repeat(fakeKey+strings.Repeat(" ", 88), 1024)
	until := time.Now().Add(2250 * time.Millisecond)
	lines := strings.Repeat(block[:384]+"\n", 256)
	for sustained && time.Now().Before(until) {
		if _, err := io.WriteString(m, lines); err != nil {
			return err
		}
	}
	// Cancel the still-open paste. The child exits on this interrupt,
	// not before the input is sent: post-exit writes belong to the shell.
	_, err := io.WriteString(m, block+"\n"+fakeKey+"\x03")
	return err
}

func TestExitDuringPasteNeverEchoesInFlightTail(t *testing.T) {
	for _, tc := range []struct {
		name  string
		limit int
	}{{"collecting", 0}, {"rejected", 4}, {"sustained", 4}} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := runnerFixture(t)
			m, s, err := pty.Open()
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, m.Close()); require.NoError(t, s.Close()) })
			out := &recording{ready: make(chan struct{}), marker: "ready"}
			r.Input, r.Output, r.Hook, r.MaxPasteBytes = s, out, nil, tc.limit
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, runErr := r.Run(ctx, "/bin/sh", []string{"-c", `stty raw -echo; printf '\033[?2004hready'; exec dd bs=1 count=13 2>/dev/null`})
				done <- runErr
			}()
			select {
			case <-out.ready:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			echo := make(chan string, 1)
			go func() {
				text, readErr := bufio.NewReader(m).ReadString(0)
				if readErr != nil {
					text = readErr.Error()
				}
				echo <- text
			}()
			_, err = io.WriteString(m, pasteStart+fakeKey)
			require.NoError(t, err)
			written := make(chan error, 1)
			go func() { written <- writePasteTail(m, tc.name == "sustained") }()
			select {
			case err = <-written:
				require.NoError(t, err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			select {
			case err = <-done:
				require.NoError(t, err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			require.Equal(t, "ready"+pasteStart+pasteEnd+"\x03", out.String())
			_, err = s.Write([]byte{0})
			require.NoError(t, err)
			select {
			case text := <-echo:
				require.Zero(t, strings.Count(text, fakeKey), "unexpected echo: %d bytes", len(text)-1)
				require.Equal(t, outerOn+outerOff+"\x00", text)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			_, err = io.WriteString(m, "next\n")
			require.NoError(t, err)
			require.NoError(t, readable(s))
			var line [5]byte
			_, err = io.ReadFull(s, line[:])
			require.NoError(t, err)
			require.Equal(t, "next\n", string(line[:]))
		})
	}
}
