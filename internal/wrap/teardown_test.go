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
}

func (p pasteTail) AfterExit(context.Context, int) error {
	// Force the last write to straddle teardown: the raw queue cannot
	// accommodate it all, and the live relay has already joined.
	go func() {
		_, err := io.WriteString(p.master, strings.Repeat(fakeKey+strings.Repeat(" ", 88), 1024)+"\n"+fakeKey+pasteEnd+"\n")
		p.written <- err
	}()
	return readable(p.slave)
}

func TestExitDuringPasteNeverEchoesInFlightTail(t *testing.T) {
	for _, limit := range []int{0, 4} {
		t.Run(map[int]string{0: "collecting", 4: "rejected"}[limit], func(t *testing.T) {
			r, _ := runnerFixture(t)
			m, s, err := pty.Open()
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, m.Close()); require.NoError(t, s.Close()) })
			tail := pasteTail{m, s, make(chan error, 1)}
			out := &recording{ready: make(chan struct{}), marker: "ready"}
			r.Input, r.Output, r.Hook, r.MaxPasteBytes = s, out, tail, limit
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, runErr := r.Run(ctx, "/bin/sh", []string{"-c", "stty raw -echo; printf ready; exec dd bs=1 count=6 2>/dev/null"})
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
			for _, ch := range []chan error{done, tail.written} {
				select {
				case err = <-ch:
					require.NoError(t, err)
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
			require.Equal(t, "ready"+pasteStart, out.String())
			_, err = s.Write([]byte{0})
			require.NoError(t, err)
			select {
			case text := <-echo:
				require.Zero(t, strings.Count(text, fakeKey), "unexpected echo: %d bytes", len(text)-1)
				require.Equal(t, "\x00", text)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		})
	}
}
