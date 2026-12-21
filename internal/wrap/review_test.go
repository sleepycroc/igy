//go:build darwin || linux

package wrap

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/creack/pty"
	"github.com/stretchr/testify/require"
	"golang.org/x/term"
)

func TestOversizePasteDiscardsThroughClosingMarker(t *testing.T) {
	var dst, notices bytes.Buffer
	stream := inputStream{runner: &Runner{Notices: &notices}, dest: &dst}
	stream.requested.Store(true)
	ctx := t.Context()
	require.NoError(t, stream.write(ctx, []byte(pasteStart)))
	padding := bytes.Repeat([]byte{' '}, 8192)
	for range maxInput / len(padding) {
		require.NoError(t, stream.write(ctx, padding))
	}
	require.NoError(t, stream.write(ctx, []byte("over limit")))
	require.NoError(t, stream.write(ctx, []byte("later bytes"+pasteEnd[:4])))
	require.NoError(t, stream.write(ctx, []byte(pasteEnd[4:])))
	require.NoError(t, stream.write(ctx, []byte("다음\x1b[A\x01")))
	require.Equal(t, pasteStart+pasteEnd+"다음\x1b[A\x01", dst.String())
	require.NotEmpty(t, notices.String())
}

func TestInterruptedPasteForwardsCancelNotPendingText(t *testing.T) {
	var dst, notices bytes.Buffer
	stream := inputStream{runner: &Runner{Notices: &notices}, dest: &dst}
	stream.requested.Store(true)
	require.NoError(t, stream.write(t.Context(), []byte(pasteStart+"pending")))
	require.NoError(t, stream.write(t.Context(), []byte{3}))
	require.Equal(t, pasteStart+pasteEnd+"\x03", dst.String())
	require.NotEmpty(t, notices.String())
}

type failedWriter struct{}

func (failedWriter) Write([]byte) (int, error) { panic("private writer detail") }

func TestWorkerFailureRestoresParentTerminal(t *testing.T) {
	if os.Getenv("IGY_TEST_WRITER_CHILD") == "1" {
		r, _ := runnerFixture(t)
		r.Input, r.Output, r.Notices, r.Hook = os.Stdin, failedWriter{}, io.Discard, nil
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		_, err := r.Run(ctx, "/bin/sh", []string{"-c", "printf ready; exec cat"})
		require.Error(t, err)
		require.NotContains(t, err.Error(), "private writer detail")
		require.NoError(t, ctx.Err())
		return
	}
	m, s, err := pty.Open()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, m.Close()); require.NoError(t, s.Close()) })
	before, err := term.GetState(int(s.Fd()))
	require.NoError(t, err)
	t.Setenv("IGY_TEST_WRITER_CHILD", "1")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	self, err := os.Executable()
	require.NoError(t, err)
	cmd := exec.CommandContext(ctx, self, "-test.run=^TestWorkerFailureRestoresParentTerminal$")
	cmd.Stdin = s
	runErr := cmd.Run()
	// Read a line to exercise canonical editing and settle Darwin's PENDIN.
	_, err = io.WriteString(m, "ax\x7fb\n")
	require.NoError(t, err)
	var line [3]byte
	_, err = io.ReadFull(s, line[:])
	require.NoError(t, err)
	require.Equal(t, "ab\n", string(line[:]))
	after, err := term.GetState(int(s.Fd()))
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.NoError(t, runErr)
	require.NoError(t, ctx.Err())
}
