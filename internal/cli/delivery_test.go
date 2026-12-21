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

func TestRestoredReceiptSurvivesFailedResultDelivery(t *testing.T) {
	for _, failure := range []string{"encode", "closed pipe"} {
		t.Run(failure, func(t *testing.T) {
			h := fakeHarness(t)
			h.invoke(t, "", "init")
			const value = "fake-result-password"
			handle := h.invoke(t, value, "add", "--type", "PW")
			p := payload{Session: "one", Call: "same", Text: handle, Path: filepath.Join(t.TempDir(), ".env")}
			require.False(t, h.execute(t, p).Block)
			p.Text = "ok" // No masked or token-info notices can satisfy this test.
			if failure == "encode" {
				event := h.Capabilities.Events["after"]
				bad := event
				bad.Parse = func(raw []byte) (adapter.Request, error) {
					req, err := event.Parse(raw)
					req.Encode = func(adapter.Response) ([]byte, error) { return nil, io.ErrUnexpectedEOF }
					return req, err
				}
				h.Capabilities.Events["after"] = bad
				denied := h.hook(t, "after", p)
				h.Capabilities.Events["after"] = event
				require.True(t, denied.Block)
				require.Nil(t, denied.Updated)
				require.Equal(t, hookFailure, denied.Model)
				require.Equal(t, hookFailure, denied.Human)
			} else {
				h.failWrite(t, "after", p)
			}

			result := h.hook(t, "after", p)
			require.False(t, result.Block)
			require.Equal(t, &p.Text, result.Updated)
			for _, channel := range []string{result.Model, result.Human} {
				require.Contains(t, channel, "[igy] restored: "+handle)
				require.NotContains(t, channel, value)
			}
			replay := h.hook(t, "after", p)
			require.False(t, replay.Block)
			require.Empty(t, replay.Model+replay.Human)
			assertContents(t, p.Path, value+"\n")
		})
	}
}
