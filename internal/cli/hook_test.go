package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/adapter"
	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/exitcheck"
)

type testHarness struct {
	adapter.Stub
}

type payload struct {
	Session          engine.Session
	Call, Text, Path string
}

type reply struct {
	Updated      *string
	Model, Human string
	Block        bool
}

func fakeHarness(t *testing.T) testHarness {
	t.Helper()
	t.Setenv("IGY_HOME", t.TempDir())
	t.Setenv("IGY_MASTER_KEY", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)))
	t.Setenv("FAKE_HOME", t.TempDir())
	events := make(map[string]adapter.Event)
	for name, flow := range map[string]adapter.Flow{
		"input": adapter.RewritePrompt, "observe": adapter.ObservePrompt,
		"before": adapter.PreTool, "after": adapter.PostTool,
	} {
		events[name] = adapter.Event{
			Flow: flow, Parse: parseFake,
			Block: func(reason string) []byte {
				data, err := json.Marshal(reply{Block: true, Model: reason, Human: reason})
				require.NoError(t, err)
				return data
			},
		}
	}
	return testHarness{adapter.Stub{
		Capabilities: adapter.Profile{Name: "fake", Events: events, Restore: adapter.Hook, Tier: "basic"},
		DirectoryEnv: "FAKE_HOME", Files: []string{"hooks", "provider"},
	}}
}

func parseFake(raw []byte) (adapter.Request, error) {
	var p payload
	if err := json.Unmarshal(raw, &p); err != nil {
		return adapter.Request{}, err
	}
	return adapter.Request{
		Session: p.Session, CallID: p.Call, Text: p.Text, Destination: exitcheck.File(p.Path),
		Encode: func(r adapter.Response) ([]byte, error) {
			if p.Call == "encoder-error" {
				return nil, errors.New("fake private diagnostic")
			}
			return json.Marshal(reply{Updated: r.Replacement, Model: r.Context, Human: r.User})
		},
	}, nil
}

func (h testHarness) Installed() bool { return true }

func (h testHarness) invoke(t *testing.T, input string, args ...string) string {
	t.Helper()
	root := newRoot(adapter.Registry{h})
	root.SetArgs(args)
	root.SetIn(strings.NewReader(input))
	var out, diagnostic bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&diagnostic)
	require.NoError(t, root.ExecuteContext(t.Context()))
	require.Empty(t, diagnostic.String())
	return strings.TrimSuffix(out.String(), "\n")
}

func (h testHarness) hook(t *testing.T, event string, p payload) reply {
	t.Helper()
	raw, err := json.Marshal(p)
	require.NoError(t, err)
	if p.Call == "malformed" {
		raw = []byte(`{"Text": "fake private diagnostic"`)
	}
	wire := h.invoke(t, string(raw), "hook", "fake", event)
	require.NotContains(t, wire, "fake private diagnostic")
	var result reply
	require.NoError(t, json.Unmarshal([]byte(wire), &result))
	return result
}

// The fake tool appends the execution input to a file. A missing update
// executes the original argument, just like a fail-open command hook.
func (h testHarness) execute(t *testing.T, p payload) reply {
	t.Helper()
	record := filepath.Join(filepath.Dir(p.Path), "history")
	require.NoError(t, os.WriteFile(record, []byte(p.Text), 0o600))
	r := h.hook(t, "before", p)
	if r.Block {
		return r
	}
	input := p.Text
	if r.Updated != nil {
		input = *r.Updated
	}
	f, err := os.OpenFile(p.Path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	require.NoError(t, err)
	_, err = f.WriteString(input + "\n")
	require.NoError(t, err)
	require.NoError(t, f.Close())
	return r
}

func TestHookRestoresOnlyForExecutionAndMatchesResult(t *testing.T) {
	h := fakeHarness(t)
	h.invoke(t, "", "init")
	const value = "fake-password-for-hook"
	handle := h.invoke(t, value, "add", "--type", "PW")
	dir := t.TempDir()
	p := payload{Session: "session", Call: "first", Text: handle, Path: filepath.Join(dir, ".env")}
	before := h.execute(t, p)
	require.False(t, before.Block)
	require.NotContains(t, before.Model+before.Human, value)
	written, err := os.ReadFile(p.Path)
	require.NoError(t, err)
	require.Equal(t, value+"\n", string(written))
	record, err := os.ReadFile(filepath.Join(dir, "history"))
	require.NoError(t, err)
	require.Equal(t, handle, string(record))

	for _, other := range []payload{{Session: "session", Call: "second"}, {Session: "other", Call: "first"}} {
		unrelated := h.hook(t, "after", other)
		require.Empty(t, unrelated.Model+unrelated.Human)
	}
	p.Text = value
	result := h.hook(t, "after", p)
	require.Equal(t, &handle, result.Updated)
	for _, channel := range []string{result.Model, result.Human} {
		require.Contains(t, channel, "[igy] restored: "+handle)
		require.Contains(t, channel, "in tool output")
		require.NotContains(t, channel, value)
	}
	replay := h.hook(t, "after", p)
	require.Empty(t, replay.Model+replay.Human)
}

func TestHookBlocksWithoutExecuting(t *testing.T) {
	for _, cause := range []string{"policy", "unreadable", "malformed", "encoder-error"} {
		t.Run(cause, func(t *testing.T) {
			h := fakeHarness(t)
			h.invoke(t, "", "init")
			const private = "fake-private-password"
			p := payload{Session: "one", Call: cause, Text: h.invoke(t, private, "add", "--type", "PW")}
			p.Path = filepath.Join(t.TempDir(), ".env")
			if cause == "policy" {
				p.Path = filepath.Join(filepath.Dir(p.Path), "source.go")
			}
			if cause == "unreadable" {
				path := filepath.Join(os.Getenv("IGY_HOME"), "vault.db")
				require.NoError(t, os.Rename(path, path+".saved"))
				require.NoError(t, os.Mkdir(path, 0o700))
			}
			r := h.execute(t, p)
			require.True(t, r.Block)
			require.Nil(t, r.Updated)
			require.NoFileExists(t, p.Path)
			for _, channel := range []string{r.Model, r.Human} {
				require.Contains(t, channel, "[igy] blocked:")
				require.NotContains(t, channel, private)
				if cause == "policy" {
					require.Contains(t, channel, "environment variable")
				}
			}
		})
	}
}

func TestHookDedupeUsesPayloadSessionAcrossCommands(t *testing.T) {
	h := fakeHarness(t)
	h.invoke(t, "", "init")
	const text = "fake@example.invalid"
	for _, id := range []engine.Session{"abc", "def"} {
		p := payload{Session: id, Text: text}
		first := h.hook(t, "input", p)
		require.NotNil(t, first.Updated)
		require.Contains(t, *first.Updated, "⟦EMAIL:")
		require.NotContains(t, *first.Updated+first.Human+first.Model, text)
		require.Equal(t, 1, strings.Count(first.Model, engine.ProtocolLine))
		require.NotContains(t, first.Human, engine.ProtocolLine)
		for _, channel := range []string{first.Model, first.Human} {
			require.Equal(t, 1, strings.Count(channel, "[igy] masked:"))
			require.Equal(t, 1, strings.Count(channel, "[igy] token info:"))
		}
		again := h.hook(t, "input", p)
		require.Equal(t, first.Updated, again.Updated)
		require.Empty(t, again.Model+again.Human)
	}
}

func TestObservePromptWarnsWithoutRewriting(t *testing.T) {
	h := fakeHarness(t)
	h.invoke(t, "", "init")
	p := payload{Session: "one", Text: "fake@example.invalid"}
	r := h.hook(t, "observe", p)
	require.False(t, r.Block)
	require.Nil(t, r.Updated)
	require.Contains(t, r.Human, "igy run")
	require.NotContains(t, r.Model+r.Human, p.Text)
}
