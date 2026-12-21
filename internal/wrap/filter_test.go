//go:build darwin || linux

package wrap

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/token"
)

func TestSplitResetsAndPrivateModes(t *testing.T) {
	r, _ := runnerFixture(t)
	var child, screen bytes.Buffer
	stream := inputStream{runner: r, dest: &child}
	filter := pasteFilter{requested: &stream.requested, ownsTerminal: true}
	for _, control := range []string{"\x1b[?1;2004;25h", "\x1bc", "\x1b[?25;2004h", "\x1b[!p"} {
		for _, b := range []byte(control) {
			visible, err := filter.filter([]byte{b})
			require.NoError(t, err)
			if b == 'c' || b == 'p' {
				// Even when split at every byte, a queue drop must affect
				// the reset and its re-enable together, never just one.
				require.Equal(t, control+outerOn, string(visible))
			}
			_, err = screen.Write(visible)
			require.NoError(t, err)
		}
		require.NoError(t, stream.write(t.Context(), []byte(pasteStart+"abc"+pasteEnd)))
	}
	require.Equal(t, "\x1b[?1;25h\x1bc"+outerOn+"\x1b[?25h\x1b[!p"+outerOn, screen.String())
	require.Equal(t, strings.Repeat(pasteStart+"abc"+pasteEnd+"abc", 2), child.String())
}

func TestUnmarkedPasteAfterControlVariants(t *testing.T) {
	for _, tc := range []struct{ name, control, visible string }{
		{"numeric_DECSTR", "\x1b[0!p", "\x1b[0!p" + outerOn},
		{"UTF8_CSI", "\u009b?25;2004l", "\u009b?25l"},
		{"embedded_CR", "\x1b[?25;\r2004l", "\r\x1b[?25l"},
		{"subparameter", "\x1b[?25:0;2004l", "\x1b[?25:0l"},
		{"RIS_with_CR", "\x1b\rc", "\r\x1bc" + outerOn},
		{"between_reset_and_enable", "\x1bc", "\x1bc" + outerOn},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := runnerFixture(t)
			var child, screen bytes.Buffer
			s := inputStream{runner: r, dest: &child}
			filter := pasteFilter{requested: &s.requested, ownsTerminal: true}
			for _, b := range []byte(tc.control + outerOn) {
				visible, err := filter.filter([]byte{b})
				require.NoError(t, err)
				_, err = screen.Write(visible)
				require.NoError(t, err)
			}
			for _, cut := range []int{len(fakeKey), 3, 20} {
				child.Reset()
				require.NoError(t, s.write(t.Context(), []byte(fakeKey[:cut])))
				require.NoError(t, s.write(t.Context(), []byte(fakeKey[cut:]+"\n")))
				require.NotContains(t, child.String(), fakeKey)
				handle := strings.TrimSuffix(strings.TrimPrefix(child.String(), pasteStart), pasteEnd+"\n")
				_, err := token.Parse(handle)
				require.NoError(t, err)
				require.Equal(t, pasteStart+handle+pasteEnd+"\n", child.String())
			}
			require.Equal(t, tc.visible, screen.String())
		})
	}
}

func TestOversizedModeStopsBeforePrompt(t *testing.T) {
	m, done := pressureSession(t, `printf A > "$FAKE_RECORD.fifo"; printf '\033[?'
		head -c 65536 /dev/zero | tr '\000' 1; printf ';2004lPROMPT'`)
	result := <-done
	require.ErrorIs(t, result.err, errModeLimit)
	require.Equal(t, outerOn+outerOff, terminalBytes(t, m, 0))
}
