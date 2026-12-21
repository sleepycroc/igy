//go:build darwin || linux

package wrap

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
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

func TestOversizedModeStopsBeforePrompt(t *testing.T) {
	m, done := pressureSession(t, `printf A > "$FAKE_RECORD.fifo"; printf '\033[?'
		head -c 65536 /dev/zero | tr '\000' 1; printf ';2004lPROMPT'`)
	result := <-done
	require.ErrorIs(t, result.err, errModeLimit)
	require.Equal(t, outerOn+outerOff, terminalBytes(t, m, 0))
}
