//go:build darwin || linux

package wrap

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
)

func TestFreshNormalizedPaste(t *testing.T) {
	r, _ := runnerFixture(t)
	var child bytes.Buffer
	s := inputStream{runner: r, dest: &child}
	s.requested.Store(true)
	const input = pasteStart + "use USER@example.org; prior ...user@example.org_backup" + pasteEnd
	require.NoError(t, s.write(t.Context(), []byte(input)))
	got := child.String()
	spans := token.Scan(got)
	require.Len(t, spans, 2)
	h := got[spans[0].Start:spans[0].End]
	require.Equal(t, pasteStart+"use "+h+"; prior ..."+h+"_backup"+pasteEnd, got)
	child.Reset()
	require.NoError(t, s.write(t.Context(), []byte(input)))
	require.Equal(t, got, child.String())
}

func TestFirstDetectionPreservesPasteBoundaries(t *testing.T) {
	r, _ := runnerFixture(t)
	var child bytes.Buffer
	s := inputStream{runner: r, dest: &child}
	s.requested.Store(true)
	const text = `C:\Users\x\fake7@example.invalid\docs | /srv/010-1234-5678/file | "quoted@example.org" | '4111-1111-1111-1111' | [900101-1234567] | C:\Users\x\fake7@example.invalid_backup`
	require.NoError(t, s.write(t.Context(), []byte(pasteStart+text+pasteEnd)))
	got := child.String()
	spans := token.Scan(got)
	require.Len(t, spans, 6)
	require.Equal(t, spans[0].Token, spans[5].Token)
	handles := make([]any, len(spans))
	for i, span := range spans {
		require.NoError(t, span.Err)
		handles[i] = got[span.Start:span.End]
	}
	const format = `C:\Users\x\%s\docs | /srv/%s/file | "%s" | '%s' | [%s] | C:\Users\x\%s_backup`
	require.Equal(t, pasteStart+fmt.Sprintf(format, handles...)+pasteEnd, got)
	restored, err := r.Engine.Restore(t.Context(), "", exitcheck.Command{}, got)
	require.NoError(t, err)
	require.Nil(t, restored.Block)
	require.Equal(t, pasteStart+text+pasteEnd, restored.Text)
	child.Reset()
	require.NoError(t, s.write(t.Context(), []byte(pasteStart+text+pasteEnd)))
	require.Equal(t, got, child.String(), "saved-value replay")
}
