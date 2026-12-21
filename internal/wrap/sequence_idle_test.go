//go:build darwin || linux

package wrap

import (
	"io"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/token"
)

func TestPTYAltShortcutBeforeSavedPaste(t *testing.T) {
	for _, mode := range []string{"plain", "framed"} {
		t.Run(mode, func(t *testing.T) {
			request := ""
			if mode == "framed" {
				request = outerOn
			}
			t.Setenv("FAKE_MODE", request)
			for _, alt := range []string{"]", "_", "P", "X", "^", "O"} {
				t.Run("Alt+"+alt, func(t *testing.T) {
					checkIdlePaste(t, "\x1b"+alt, "")
				})
			}
		})
	}
}

func TestPTYReleasedShortcutBeforeSavedPaste(t *testing.T) {
	for _, mode := range []string{"plain", "framed"} {
		t.Run(mode, func(t *testing.T) {
			request := ""
			if mode == "framed" {
				request = outerOn
			}
			t.Setenv("FAKE_MODE", request)
			for _, key := range []struct{ name, shortcut string }{
				{"Escape", "\x1b"}, {"AltBracket", "\x1b["},
			} {
				t.Run(key.name, func(t *testing.T) {
					for _, leading := range []string{"PASSWORD=", "X-Api-Key: ", "_token ", "^", "]", "1 ", "2 "} {
						t.Run(leading, func(t *testing.T) {
							checkIdlePaste(t, key.shortcut, leading)
						})
					}
				})
			}
		})
	}
}

func checkIdlePaste(t *testing.T, shortcut, leading string) {
	t.Helper()
	t.Run("unmarked", func(t *testing.T) {
		recordIdlePaste(t, shortcut, leading+fakeKey)
	})
	t.Run("marked", func(t *testing.T) {
		recordIdlePaste(t, shortcut, pasteStart+leading+fakeKey+pasteEnd)
	})
}

func recordIdlePaste(t *testing.T, shortcut, data string) {
	t.Helper()
	t.Setenv("SHORTCUT_BYTES", strconv.Itoa(len(shortcut)))
	m, done := pressureSession(t, `printf '%sR' "$FAKE_MODE"; printf A > "$FAKE_RECORD.fifo"
		IFS= read -r saved; printf '%s\n' "$saved" > "$FAKE_RECORD"; printf SAVED
		dd bs=1 count="$SHORTCUT_BYTES" >> "$FAKE_RECORD" 2>/dev/null; printf A
		IFS= read -r line; printf %s "$line" >> "$FAKE_RECORD"`)
	var ready [len(outerOn) + 1]byte
	_, err := io.ReadFull(m, ready[:])
	require.NoError(t, err)
	require.Equal(t, outerOn+"R", string(ready[:]))
	// Save the value via an ordinary bracketed paste first. Wait for
	// the shell read to finish before sending the shortcut.
	_, err = io.WriteString(m, pasteStart+fakeKey+pasteEnd+"\n")
	require.NoError(t, err)
	var screen strings.Builder
	var buf [256]byte
	for !strings.HasSuffix(screen.String(), "SAVED") {
		require.NoError(t, readable(m))
		n, readErr := m.Read(buf[:])
		require.NoError(t, readErr)
		_, readErr = screen.Write(buf[:n])
		require.NoError(t, readErr)
	}
	require.NotContains(t, screen.String(), fakeKey)
	_, err = io.WriteString(m, shortcut)
	require.NoError(t, err)
	requireAck(t, m)
	// Observe an idle interval longer than the shortcut window. No input
	// or output should be required to leave the incomplete report state.
	require.Empty(t, terminalBytes(t, m, 100))
	_, err = io.WriteString(m, data+"\n")
	require.NoError(t, err)
	result := <-done
	require.NoError(t, result.err)
	require.Zero(t, result.code)
	record, err := os.ReadFile(os.Getenv("FAKE_RECORD"))
	require.NoError(t, err)
	saved, delivered, ok := strings.Cut(string(record), "\n")
	require.True(t, ok)
	require.NotContains(t, delivered, fakeKey)
	handle := strings.TrimSuffix(strings.TrimPrefix(saved, pasteStart), pasteEnd)
	_, err = token.Parse(handle)
	require.NoError(t, err)
	text := strings.TrimSuffix(strings.TrimPrefix(data, pasteStart), pasteEnd)
	want := strings.Replace(text, fakeKey, handle, 1)
	if os.Getenv("FAKE_MODE") == outerOn {
		want = pasteStart + want + pasteEnd
	}
	require.Equal(t, shortcut+want, delivered)
}
