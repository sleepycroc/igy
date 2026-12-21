//go:build darwin || linux

package wrap

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/token"
)

func TestUnmarkedPasteAcrossReads(t *testing.T) {
	r, _ := runnerFixture(t)
	for cut := 1; cut <= len(fakeKey); cut++ {
		var child bytes.Buffer
		s := inputStream{runner: r, dest: &child}
		require.NoError(t, s.write(t.Context(), []byte(fakeKey[:cut])))
		require.Empty(t, child.Bytes(), "premature delivery at split %d", cut)
		require.NoError(t, s.write(t.Context(), []byte(fakeKey[cut:]+"\r")))
		handle, ok := strings.CutSuffix(child.String(), "\r")
		require.True(t, ok)
		_, err := token.Parse(handle)
		require.NoError(t, err, "split %d", cut)
	}
}

func TestOversizedUnmarkedBurstDropsThroughBoundary(t *testing.T) {
	r, _ := runnerFixture(t)
	r.MaxPasteBytes = 16
	var child, notices bytes.Buffer
	r.Notices = &notices
	s := inputStream{runner: r, dest: &child}
	for _, part := range []string{fakeKey[:12], fakeKey[12:], "more", "\rnext\n"} {
		require.NoError(t, s.write(t.Context(), []byte(part)))
	}
	require.Equal(t, "\rnext\n", child.String())
	require.NotEmpty(t, notices.String())
	require.NotContains(t, notices.String(), fakeKey)
}

func TestUnmarkedPasteDuringReset(t *testing.T) {
	// Consume exactly through RIS, without reading its following re-enable.
	m, done := pressureSession(t, `printf 'READY'; printf A > "$FAKE_RECORD.fifo"
		dd bs=1 count=1 >/dev/null 2>&1; printf '\033c\033[?2004hPROMPT'
		IFS= read -r line; printf %s "$line" > "$FAKE_RECORD"`)
	var initial [len(outerOn) + 5]byte
	_, err := io.ReadFull(m, initial[:])
	require.NoError(t, err)
	require.Equal(t, outerOn+"READY", string(initial[:]))
	_, err = io.WriteString(m, "?")
	require.NoError(t, err)
	var reset [2]byte
	_, err = io.ReadFull(m, reset[:])
	require.NoError(t, err)
	require.Equal(t, "\x1bc", string(reset[:]))
	_, err = io.WriteString(m, fakeKey+"\n")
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
}

func TestUnmarkedPasteWithoutEnter(t *testing.T) {
	m, done := pressureSession(t, `printf A > "$FAKE_RECORD.fifo"
		dd bs=1 count=1 of="$FAKE_RECORD" 2>/dev/null; printf A
		IFS= read -r line; printf %s "$line" >> "$FAKE_RECORD"`)
	var start [len(outerOn)]byte
	_, err := io.ReadFull(m, start[:])
	require.NoError(t, err)
	_, err = io.WriteString(m, fakeKey)
	require.NoError(t, err)
	require.NoError(t, readable(m))
	// The child must receive the token before a later keystroke.
	require.True(t, strings.HasSuffix(terminalBytes(t, m, 50), "A"))
	_, err = io.WriteString(m, "\n")
	require.NoError(t, err)
	result := <-done
	require.NoError(t, result.err)
	record, err := os.ReadFile(os.Getenv("FAKE_RECORD"))
	require.NoError(t, err)
	_, err = token.Parse(string(record))
	require.NoError(t, err)
}

func TestIndividualKeysAndKoreanCommit(t *testing.T) {
	m, done := pressureSession(t, `printf '\033[?2004hR'; printf A > "$FAKE_RECORD.fifo"
		for n in 1 3 6 9 3; do dd bs=1 count=$n >> "$FAKE_RECORD" 2>/dev/null; printf A; done`)
	var start [len(outerOn) + 1]byte
	_, err := io.ReadFull(m, start[:])
	require.NoError(t, err)
	for _, key := range []string{"x", "한", "입력", "한글값", "\x1b[A"} {
		_, err = io.WriteString(m, key)
		require.NoError(t, err)
		requireAck(t, m)
	}
	result := <-done
	require.NoError(t, result.err)
	record, err := os.ReadFile(os.Getenv("FAKE_RECORD"))
	require.NoError(t, err)
	require.Equal(t, "x한입력한글값\x1b[A", string(record))
}

func TestUnmarkedPasteAfterReleasedShortcut(t *testing.T) {
	m, done := pressureSession(t, `printf A > "$FAKE_RECORD.fifo"
		dd bs=1 count=2 of="$FAKE_RECORD" 2>/dev/null; printf A
		IFS= read -r line; printf %s "$line" >> "$FAKE_RECORD"`)
	var start [len(outerOn)]byte
	_, err := io.ReadFull(m, start[:])
	require.NoError(t, err)
	_, err = io.WriteString(m, "\x1b[")
	require.NoError(t, err)
	requireAck(t, m)
	_, err = io.WriteString(m, fakeKey+"\n")
	require.NoError(t, err)
	result := <-done
	require.NoError(t, result.err)
	record, err := os.ReadFile(os.Getenv("FAKE_RECORD"))
	require.NoError(t, err)
	require.NotContains(t, string(record), fakeKey)
	handle, ok := strings.CutPrefix(string(record), "\x1b[")
	require.True(t, ok)
	_, err = token.Parse(handle)
	require.NoError(t, err)
}

func TestPTYUnchangedBurstsStayUnframed(t *testing.T) {
	t.Setenv("FAKE_MODE", outerOn)
	for _, text := range []string{"abcdefgh", "hello world", "한글입력테스트입니다"} {
		t.Run(text, func(t *testing.T) {
			require.Equal(t, text, recordTerminalInput(t, "", text))
		})
	}
}
