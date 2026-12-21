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

type pasteTail struct {
	master, slave *os.File
	written       chan error
	closing       chan struct{}
	sustained     bool
}

func (p pasteTail) AfterExit(context.Context, int) error {
	// Force the last write to straddle teardown: the raw queue cannot
	// accommodate it all, and the live relay has already joined.
	go func() {
		block := strings.Repeat(fakeKey+strings.Repeat(" ", 88), 1024)
		// Keep a single paste active beyond the old absolute cutoff,
		// independent of the host's PTY throughput.
		until := time.Now().Add(2250 * time.Millisecond)
		lines := strings.Repeat(block[:384]+"\n", 256)
		for p.sustained && time.Now().Before(until) {
			if _, err := io.WriteString(p.master, lines); err != nil {
				p.written <- err
				return
			}
		}
		close(p.closing)
		_, err := io.WriteString(p.master, block+"\n"+fakeKey+pasteEnd+"\n")
		p.written <- err
	}()
	return readable(p.slave)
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
			tail := pasteTail{m, s, make(chan error, 1), make(chan struct{}), tc.name == "sustained"}
			out := &recording{ready: make(chan struct{}), marker: "ready"}
			r.Input, r.Output, r.Hook, r.MaxPasteBytes = s, out, tail, tc.limit
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, runErr := r.Run(ctx, "/bin/sh", []string{"-c", `stty raw -echo; printf '\033[?2004hready'; exec dd bs=1 count=6 2>/dev/null`})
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
			select {
			case err = <-done:
				require.NoError(t, err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			require.Equal(t, "ready"+pasteStart, out.String())
			select {
			case <-tail.closing:
			default:
				t.Fatal("restored before writer reached closing marker")
			}
			select {
			case err = <-tail.written:
				require.NoError(t, err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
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
