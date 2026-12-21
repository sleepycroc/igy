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

// Record a complete line, not just the expected length: extra inserted
// markers must also be visible. An optional child ACK forces a read split
// after a shortcut prefix has actually been released.
func recordTerminalInput(t *testing.T, prefix, rest string) string {
	t.Helper()
	t.Setenv("PREFIX_BYTES", strconv.Itoa(len(prefix)))
	m, done := pressureSession(t, `printf '%sR' "$FAKE_MODE"; printf A > "$FAKE_RECORD.fifo"
		if [ "$PREFIX_BYTES" -gt 0 ]; then
			dd bs=1 count="$PREFIX_BYTES" of="$FAKE_RECORD" 2>/dev/null; printf A
		fi
		IFS= read -r line; printf %s "$line" >> "$FAKE_RECORD"`)
	var ready [len(outerOn) + 1]byte
	_, err := io.ReadFull(m, ready[:])
	require.NoError(t, err)
	require.Equal(t, outerOn+"R", string(ready[:]))
	if prefix != "" {
		_, err = io.WriteString(m, prefix)
		require.NoError(t, err)
		requireAck(t, m)
	}
	_, err = io.WriteString(m, rest+"\n")
	require.NoError(t, err)
	result := <-done
	require.NoError(t, result.err)
	require.Zero(t, result.code)
	record, err := os.ReadFile(os.Getenv("FAKE_RECORD"))
	require.NoError(t, err)
	return string(record)
}

func TestPTYTerminalReportsAreVerbatim(t *testing.T) {
	for _, mode := range []string{"plain", "framed"} {
		t.Run(mode, func(t *testing.T) {
			request := ""
			if mode == "framed" {
				request = outerOn
			}
			t.Setenv("FAKE_MODE", request)
			for _, tc := range []struct{ name, prefix, rest string }{
				{"SGR_click", "", "\x1b[<0;120;45M"},
				{"SGR_release", "", "\x1b[<0;120;45m"},
				{"SGR_wheel", "\x1b[", "<64;10;5M"},
				{"X10", "", "\x1b[M xy\x1b[M`AB"},
				{"OSC_10", "", "\x1b]10;rgb:ffff/ffff/ffff\a"},
				{"OSC_11", "\x1b", "]11;rgb:1e1e/1e1e/1e1e\x1b\\"},
				{"DA", "", "\x1b[?62;4;6;22;28c\x1b[>0;276;0c"},
				{"DSR", "", "\x1b[0n\x1b[1234;5678R"},
				{"DECRQM", "", "\x1b[?2026;2$y"},
				{"DECRQM_released", "\x1b[2", "026;12345678$y"},
				{"SS3", "", "\x1bOP\x1bO1;5A"},
				// A value the masker recognizes proves the sequence was
				// excluded, not merely sent without framing.
				{"OSC_payload", "\x1b]0;", "test@example.com\a"},
				{"DCS", "\x1bP", "test@example.com\x1b\\"},
				{"APC", "", "\x1b_test@example.com\x1b\\"},
				{"PM", "", "\x1b^test@example.com\x1b\\"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					require.Equal(t, tc.prefix+tc.rest, recordTerminalInput(t, tc.prefix, tc.rest))
				})
			}
		})
	}
}

func TestPTYReportEndsBeforeUnmarkedPaste(t *testing.T) {
	t.Setenv("FAKE_MODE", outerOn)
	for _, tc := range []struct{ name, prefix, rest string }{
		{"X10", "\x1b[", "M xy"},
		{"SGR", "\x1b[", "<64;10;5M"},
		{"OSC", "\x1b]10;", "rgb:aaaa/bbbb/cccc\a"},
		{"split_ST", "\x1b]11;rgb:1111/2222/3333\x1b", "\\"},
		{"released_CSI_final", "\x1b[2", "R"},
		{"released_arrow", "\x1b[", "A"},
		{"DCS", "", "\x1bP1$r0m\x1b\\"},
		{"SS3", "", "\x1bOP"},
		{"SS3_digit", "", "\x1bO1"},
		{"SS3_intermediate", "", "\x1bO;"},
		{"Alt", "", "\x1bx"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := recordTerminalInput(t, tc.prefix, tc.rest+fakeKey)
			require.NotContains(t, got, fakeKey)
			start := tc.prefix + tc.rest + pasteStart
			handle := strings.TrimSuffix(strings.TrimPrefix(got, start), pasteEnd)
			_, err := token.Parse(handle)
			require.NoError(t, err)
			require.Equal(t, start+handle+pasteEnd, got)
		})
	}
}
