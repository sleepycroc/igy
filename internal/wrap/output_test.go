//go:build darwin || linux

package wrap

import (
	"context"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/creack/pty"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestRestoreWithUnreadOutput(t *testing.T) {
	if mode := os.Getenv("IGY_TEST_UNREAD"); mode != "" {
		r, _ := runnerFixture(t)
		r.Input, r.Output, r.Hook = os.Stdin, os.Stdin, nil
		script, want := "printf X", 0
		switch mode {
		case "finite":
			script = "exec head -c 3072 /dev/zero"
		case "interrupt":
			script, want = "exec yes", 130
		case "saturated":
			script, want = "exec yes", 143
		}
		code, err := r.Run(t.Context(), "/bin/sh", []string{"-c", script})
		require.NoError(t, err)
		require.Equal(t, want, code)
		return
	}
	for _, mode := range []string{"one_byte", "saturated", "finite", "interrupt"} {
		t.Run(mode, func(t *testing.T) {
			m, s, err := pty.Open()
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, m.Close()); require.NoError(t, s.Close()) })
			// Darwin records the first write in F_GETFL. Prime that bit
			// before comparing the borrowed descriptor across Run.
			var b [1]byte
			_, err = s.Write([]byte{'!'})
			require.NoError(t, err)
			_, err = m.Read(b[:])
			require.NoError(t, err)
			require.Equal(t, byte('!'), b[0])
			before, err := unix.IoctlGetTermios(int(s.Fd()), getMode)
			require.NoError(t, err)
			flags, err := unix.FcntlInt(s.Fd(), unix.F_GETFL, 0)
			require.NoError(t, err)
			t.Setenv("IGY_TEST_UNREAD", mode)
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			self, err := os.Executable()
			require.NoError(t, err)
			cmd := exec.CommandContext(ctx, self, "-test.run=^TestRestoreWithUnreadOutput$")
			cmd.Stdin, cmd.Stdout, cmd.Stderr = s, os.Stderr, os.Stderr
			require.NoError(t, cmd.Start())
			var enabled [len(outerOn)]byte
			require.NoError(t, readable(m))
			_, err = io.ReadFull(m, enabled[:])
			require.NoError(t, err)
			require.Equal(t, outerOn, string(enabled[:]))
			require.NoError(t, readable(m))
			switch mode {
			case "saturated":
				require.NoError(t, cmd.Process.Signal(unix.SIGTERM))
			case "interrupt":
				require.NoError(t, cmd.Process.Signal(unix.SIGINT))
			}
			runErr := cmd.Wait()
			after, err := unix.IoctlGetTermios(int(s.Fd()), getMode)
			require.NoError(t, err)
			after.Lflag &^= unix.PENDIN
			require.Equal(t, before, after)
			require.NoError(t, runErr)
			restored, err := unix.FcntlInt(s.Fd(), unix.F_GETFL, 0)
			require.NoError(t, err)
			require.Equal(t, flags, restored)
			remaining := terminalBytes(t, m, 0)
			require.True(t, strings.HasSuffix(remaining, outerOff), "reset missing after %s", mode)
			if mode == "one_byte" {
				require.Equal(t, "X"+outerOff, remaining)
			}
		})
	}
}
