//go:build darwin || linux

package wrap

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/token"
)

func TestPTYUnterminatedStringHasBoundedPayload(t *testing.T) {
	t.Setenv("FAKE_MODE", outerOn)
	for _, tc := range []struct{ name, introducer string }{
		{"OSC", "]"}, {"DCS", "P"}, {"SOS", "X"}, {"PM", "^"}, {"APC", "_"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// No idle gap and no terminator: only the payload limit can
			// return subsequent text to masking. The report spans PTY reads.
			report := "\x1b" + tc.introducer + strings.Repeat("x", 4096)
			got := recordTerminalInput(t, "", report+fakeKey)
			require.NotContains(t, got, fakeKey)
			start := report + pasteStart
			handle := strings.TrimSuffix(strings.TrimPrefix(got, start), pasteEnd)
			_, err := token.Parse(handle)
			require.NoError(t, err)
			require.Equal(t, start+handle+pasteEnd, got)
		})
	}
}
