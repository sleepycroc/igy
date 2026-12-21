package cli

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/adapter"
	"github.com/sleepycroc/igy/internal/engine"
)

func TestSeparateRegistrationsShareNeitherNoticeClaimsNorProtocol(t *testing.T) {
	first := fakeHarness(t)
	first.invoke(t, "", "init")
	second := first
	second.Capabilities.Name = "fake:alt"
	registry := adapter.Registry{first, second}
	for _, sessions := range [][2]engine.Session{{"local-1", "local-1"}, {"", ""}, {"alt:1", "1"}} {
		for i := range 2 {
			for index, h := range registry {
				session := sessions[index]
				p := payload{Session: session, Text: "fake@example.invalid"}
				r := registeredHook(t, registry, hookCall{h.Profile().Name, "input", p})
				want := 1
				if i > 0 && session != "" {
					want = 0
				}
				require.Equal(t, want, strings.Count(r.Model, engine.ProtocolLine))
				for _, channel := range []string{r.Model, r.Human} {
					require.Equal(t, want, strings.Count(channel, "[igy] masked:"))
					require.Equal(t, want, strings.Count(channel, "[igy] token info:"))
				}
			}
		}
	}
}

type hookCall struct {
	name, event string
	p           payload
}

func registeredHook(t *testing.T, registry adapter.Registry, call hookCall) reply {
	t.Helper()
	data, err := json.Marshal(call.p)
	require.NoError(t, err)
	root := newRoot(registry)
	root.SetArgs([]string{"hook", call.name, call.event})
	root.SetIn(bytes.NewReader(data))
	var out bytes.Buffer
	root.SetOut(&out)
	require.NoError(t, root.ExecuteContext(t.Context()))
	var r reply
	require.NoError(t, json.Unmarshal(out.Bytes(), &r))
	require.False(t, r.Block)
	return r
}

func TestReceiptBelongsToExactHarnessAndSessionPair(t *testing.T) {
	first := fakeHarness(t)
	first.invoke(t, "", "init")
	second := first
	second.Capabilities.Name = "fake:alt"
	registry := adapter.Registry{first, second}
	handle := first.invoke(t, "fake-private-password", "add", "--type", "PW")
	calls := []hookCall{
		{"fake", "after", payload{Session: "alt:1", Call: "1"}},
		{"fake:alt", "after", payload{Session: "1", Call: "1"}},
	}
	for i, owner := range calls {
		before := owner
		before.event = "before"
		before.p.Text, before.p.Path = handle, filepath.Join(t.TempDir(), ".env")
		require.NotNil(t, registeredHook(t, registry, before).Updated)
		other := registeredHook(t, registry, calls[1-i])
		require.Empty(t, other.Model+other.Human)
		right := registeredHook(t, registry, owner)
		require.Contains(t, right.Model, "[igy] restored: "+handle)
		require.Contains(t, right.Human, "[igy] restored: "+handle)
	}
}
