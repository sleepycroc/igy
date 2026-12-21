//go:build darwin || linux

package wrap

import (
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/sleepycroc/igy/internal/token"
)

func TestAltBracketAndLateOpener(t *testing.T) {
	for _, mode := range []string{"plain", "framed"} {
		t.Run(mode, func(t *testing.T) {
			request := ""
			if mode == "framed" {
				request = outerOn
			}
			t.Setenv("FAKE_MODE", request)
			// Each acknowledgement proves the child received the held bytes
			// before the next input, without using a sleep to split the paste.
			m, done := pressureSession(t, `printf '%sR' "$FAKE_MODE"; printf A > "$FAKE_RECORD.fifo"
				for n in 2 1 1 1; do
					dd bs=1 count=$n >> "$FAKE_RECORD" 2>/dev/null; printf A
				done
				IFS= read -r line; printf %s "$line" >> "$FAKE_RECORD"`)
			var ready [len(outerOn) + 1]byte
			_, err := io.ReadFull(m, ready[:])
			require.NoError(t, err)
			require.Equal(t, outerOn+"R", string(ready[:]))
			for _, part := range []string{"\x1b[", "2", "0", "0"} {
				_, err = io.WriteString(m, part)
				require.NoError(t, err)
				requireAck(t, m)
			}
			_, err = io.WriteString(m, "~"+fakeKey+pasteEnd+"!\n")
			require.NoError(t, err)
			result := <-done
			require.NoError(t, result.err)
			record, err := os.ReadFile(os.Getenv("FAKE_RECORD"))
			require.NoError(t, err)
			require.NotContains(t, string(record), fakeKey)
			// Bytes delivered as keys cannot be retracted. Do not send any
			// additional framing for an unframed child.
			prefix, suffix := "\x1b[200", "!"
			if mode == "framed" {
				prefix, suffix = pasteStart, pasteEnd+"!"
			}
			handle := strings.TrimSuffix(strings.TrimPrefix(string(record), prefix), suffix)
			_, err = token.Parse(handle)
			require.NoError(t, err)
			require.Equal(t, prefix+handle+suffix, string(record))
		})
	}
}

func requireAck(t *testing.T, m *os.File) {
	t.Helper()
	fds := []unix.PollFd{{Fd: int32(m.Fd()), Events: unix.POLLIN}}
	for {
		n, err := unix.Poll(fds, 1000)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		require.NoError(t, err)
		require.Equal(t, 1, n, "child did not receive the prefix without another key")
		var ack [1]byte
		_, err = io.ReadFull(m, ack[:])
		require.NoError(t, err)
		require.Equal(t, byte('A'), ack[0])
		return
	}
}
