package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/adapter"
)

type brokenOutput struct{}

func (brokenOutput) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func (h testHarness) failWrite(t *testing.T, name string, p payload) {
	t.Helper()
	root := newRoot(adapter.Registry{h})
	root.SetArgs([]string{"hook", "fake", name})
	raw, err := json.Marshal(p)
	require.NoError(t, err)
	root.SetIn(bytes.NewReader(raw))
	root.SetOut(brokenOutput{})
	root.SetErr(io.Discard)
	require.Error(t, root.ExecuteContext(t.Context()))
}

func TestFailedPreToolWriteDoesNotReserveCall(t *testing.T) {
	h := fakeHarness(t)
	h.invoke(t, "", "init")
	const value = "fake-retry-password"
	p := payload{
		Session: "one", Call: "same", Text: h.invoke(t, value, "add", "--type", "PW"),
		Path: filepath.Join(t.TempDir(), ".env"),
	}
	h.failWrite(t, "before", p)
	require.False(t, h.execute(t, p).Block)
	assertContents(t, p.Path, value+"\n")
	result := h.hook(t, "after", payload{Session: p.Session, Call: p.Call})
	require.Contains(t, result.Model, "[igy] restored: "+p.Text)
}

func TestFirstNoticeClaimsDoNotAffectMaskingAfterWriteFailure(t *testing.T) {
	h := fakeHarness(t)
	h.invoke(t, "", "init")
	p := payload{Session: "one", Text: "fake@example.invalid"}
	h.failWrite(t, "input", p)
	r := h.hook(t, "input", p)
	require.False(t, r.Block)
	require.NotNil(t, r.Updated)
	require.Contains(t, *r.Updated, "⟦EMAIL:")
	require.NotContains(t, *r.Updated, p.Text)
	require.Empty(t, r.Model+r.Human)
}
