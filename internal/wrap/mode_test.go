//go:build darwin || linux

package wrap

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/sleepycroc/igy/internal/token"
)

const (
	outerOn  = "\x1b[?2004h"
	outerOff = "\x1b[?2004l"
)

func terminalBytes(t *testing.T, m *os.File, timeout int) string {
	t.Helper()
	var out bytes.Buffer
	var buf [8192]byte
	fds := []unix.PollFd{{Fd: int32(m.Fd()), Events: unix.POLLIN}}
	for {
		n, err := unix.Poll(fds, timeout)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		require.NoError(t, err)
		if n == 0 {
			return out.String()
		}
		n, err = m.Read(buf[:])
		require.NoError(t, err)
		_, err = out.Write(buf[:n])
		require.NoError(t, err)
	}
}

func TestPasteModeSurvivesOutputPressure(t *testing.T) {
	m, done := pressureSession(t, burst+`printf '\033[?2004h'; printf A > "$FAKE_RECORD.fifo"
		dd bs=1 count=1 >/dev/null 2>&1; printf PROMPT
		IFS= read -r line; printf %s "$line" > "$FAKE_RECORD"`)
	screen := terminalBytes(t, m, 200)
	_, err := io.WriteString(m, "?")
	require.NoError(t, err)
	require.NoError(t, readable(m))
	screen += terminalBytes(t, m, 100)
	require.True(t, strings.HasSuffix(screen, "PROMPT"))
	// Emulate the terminal: only bracket the paste if actually enabled.
	data := fakeKey
	if strings.LastIndex(screen, outerOn) > strings.LastIndex(screen, outerOff) {
		data = pasteStart + data + pasteEnd
	}
	_, err = io.WriteString(m, data+"\n")
	require.NoError(t, err)
	result := <-done
	require.NoError(t, result.err)
	record, err := os.ReadFile(os.Getenv("FAKE_RECORD"))
	require.NoError(t, err)
	require.NotContains(t, string(record), fakeKey)
	handle := strings.TrimSuffix(strings.TrimPrefix(string(record), pasteStart), pasteEnd)
	_, err = token.Parse(handle)
	require.NoError(t, err)
	require.Equal(t, pasteStart+handle+pasteEnd, string(record))
	require.True(t, strings.HasPrefix(screen, outerOn))
	require.Equal(t, 1, strings.Count(screen, outerOn))
}

func TestResetSurvivesUnreadOutput(t *testing.T) {
	m, done := pressureSession(t, `printf '\033[?2004hREADY'; printf A > "$FAKE_RECORD.fifo"
		dd bs=1 count=1 >/dev/null 2>&1; head -c 3072 /dev/zero; printf '\033[?2004l'; exit 37`)
	var ready [13]byte
	_, err := io.ReadFull(m, ready[:])
	require.NoError(t, err)
	require.Equal(t, outerOn+"READY", string(ready[:]))
	_, err = io.WriteString(m, "!")
	require.NoError(t, err)
	result := <-done
	require.NoError(t, result.err)
	require.Equal(t, 37, result.code)
	require.True(t, strings.HasSuffix(terminalBytes(t, m, 0), outerOff), "missing terminal reset after exit")
}

func TestUnframedHarnessReceivesOnlyMaskedText(t *testing.T) {
	m, done := pressureSession(t, `printf '\033[?2004h\033[?2004lREADY'; printf A > "$FAKE_RECORD.fifo"
		IFS= read -r line; printf %s "$line" > "$FAKE_RECORD"`)
	require.NoError(t, readable(m))
	screen := terminalBytes(t, m, 100)
	_, err := io.WriteString(m, "\x1b[A"+pasteStart+fakeKey+pasteEnd+"한글\n")
	require.NoError(t, err)
	result := <-done
	require.NoError(t, result.err)
	record, err := os.ReadFile(os.Getenv("FAKE_RECORD"))
	require.NoError(t, err)
	handle := strings.TrimSuffix(strings.TrimPrefix(string(record), "\x1b[A"), "한글")
	_, err = token.Parse(handle)
	require.NoError(t, err)
	require.Equal(t, "\x1b[A"+handle+"한글", string(record))
	require.Equal(t, outerOn+"READY", screen)
}

func TestStandaloneEscapeReachesUnframedHarness(t *testing.T) {
	m, done := pressureSession(t, `printf A > "$FAKE_RECORD.fifo"; exec dd bs=1 count=1 of="$FAKE_RECORD" 2>/dev/null`)
	_, err := io.WriteString(m, "\x1b")
	require.NoError(t, err)
	result := <-done
	require.NoError(t, result.err)
	record, err := os.ReadFile(os.Getenv("FAKE_RECORD"))
	require.NoError(t, err)
	require.Equal(t, "\x1b", string(record))
}
