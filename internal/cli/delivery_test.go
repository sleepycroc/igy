package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/adapter"
	"github.com/sleepycroc/igy/internal/engine"
)

type brokenOutput struct{}

func (brokenOutput) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func (h testHarness) failEncoding(t *testing.T, name string, p payload) {
	t.Helper()
	event := h.Capabilities.Events[name]
	broken := event
	broken.Parse = func(data []byte) (adapter.Request, error) {
		req, err := event.Parse(data)
		req.Encode = func(adapter.Response) ([]byte, error) { return nil, io.ErrUnexpectedEOF }
		return req, err
	}
	h.Capabilities.Events[name] = broken
	defer func() { h.Capabilities.Events[name] = event }()
	require.True(t, h.hook(t, name, p).Block)
}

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

func TestNoticesSurviveFailedDelivery(t *testing.T) {
	for _, event := range []string{"input", "after"} {
		for _, failure := range []string{"encode", "write"} {
			t.Run(event+"/"+failure, func(t *testing.T) {
				h := fakeHarness(t)
				h.invoke(t, "", "init")
				p := payload{Session: "one", Call: "same", Text: "fake@example.invalid"}
				var restored string
				if event == "after" {
					restored = h.invoke(t, "fake-password", "add", "--type", "PW")
					pre := p
					pre.Text, pre.Path = restored, filepath.Join(t.TempDir(), ".env")
					require.False(t, h.execute(t, pre).Block)
				}
				if failure == "encode" {
					h.failEncoding(t, event, p)
				} else {
					h.failWrite(t, event, p)
				}
				r := h.hook(t, event, p)
				require.False(t, r.Block)
				if event == "input" {
					require.Equal(t, 1, strings.Count(r.Model, engine.ProtocolLine))
				}
				for _, channel := range []string{r.Model, r.Human} {
					if event == "after" {
						require.Contains(t, channel, "[igy] restored: "+restored)
					}
					require.Equal(t, 1, strings.Count(channel, "[igy] masked:"))
					require.Equal(t, 1, strings.Count(channel, "[igy] token info:"))
				}
				replay := h.hook(t, event, p)
				require.False(t, replay.Block)
				require.Empty(t, replay.Model+replay.Human)
			})
		}
	}
}
