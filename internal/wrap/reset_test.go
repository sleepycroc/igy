//go:build darwin || linux

package wrap

import (
	"io"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/token"
)

// Apply the controls observed on the wire, not the child's preferences.
// Both resets clear paste mode; DECSET/DECRST affect every listed mode.
func terminalPaste(screen string) string {
	controls := regexp.MustCompile(`\x1b(?:c|\[!p|\[\?([0-9;]+)([hl]))`)
	enabled := false
	for _, match := range controls.FindAllStringSubmatch(screen, -1) {
		switch {
		case match[2] == "":
			enabled = false
		case strings.Contains(";"+match[1]+";", ";2004;"):
			enabled = match[2] == "h"
		}
	}
	if enabled {
		return pasteStart + fakeKey + pasteEnd
	}
	return fakeKey
}

func TestPasteAfterTerminalControlsUnderPressure(t *testing.T) {
	for _, tc := range []struct {
		name, controls, visible string
		framed                  bool
	}{
		{"full_reset", "\x1bc" + outerOn, "\x1bc" + outerOn, true},
		{"soft_reset", outerOn + "\x1b[!p", "\x1b[!p" + outerOn, false},
		{"disable_last", "\x1b[?1049;2004l" + outerOn, "\x1b[?1049l", true},
		{"disable_first", outerOn + "\x1b[?2004;25l", "\x1b[?25l", false},
		{"enable_first", "\x1b[?2004;1h", "\x1b[?1h", true},
		{"enable_middle", "\x1b[?25;2004;1h", "\x1b[?25;1h", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("FAKE_CONTROLS", tc.controls)
			m, done := pressureSession(t, burst+`printf A > "$FAKE_RECORD.fifo"
				dd bs=1 count=1 >/dev/null 2>&1; printf '%sPROMPT' "$FAKE_CONTROLS"
				IFS= read -r line; printf %s "$line" > "$FAKE_RECORD"`)
			screen := terminalBytes(t, m, 200)
			require.True(t, strings.HasPrefix(screen, outerOn))
			_, err := io.WriteString(m, "?")
			require.NoError(t, err)
			require.NoError(t, readable(m))
			prompt := terminalBytes(t, m, 100)
			_, err = io.WriteString(m, terminalPaste(screen+prompt)+"\n")
			require.NoError(t, err)
			result := <-done
			require.NoError(t, result.err)
			record, err := os.ReadFile(os.Getenv("FAKE_RECORD"))
			require.NoError(t, err)
			require.NotContains(t, string(record), fakeKey)
			handle := strings.TrimSuffix(strings.TrimPrefix(string(record), pasteStart), pasteEnd)
			_, err = token.Parse(handle)
			require.NoError(t, err)
			want := handle
			if tc.framed {
				want = pasteStart + handle + pasteEnd
			}
			require.Equal(t, want, string(record))
			require.Equal(t, tc.visible+"PROMPT", prompt)
		})
	}
}
