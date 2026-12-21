package cli

import (
	"bytes"
	"encoding/json"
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
	second.Capabilities.Name = "second"
	registry := adapter.Registry{first, second}
	for _, session := range []engine.Session{"local-1", ""} {
		data, err := json.Marshal(payload{Session: session, Text: "fake@example.invalid"})
		require.NoError(t, err)
		for i := range 2 {
			for _, h := range registry {
				root := newRoot(registry)
				root.SetArgs([]string{"hook", h.Profile().Name, "input"})
				root.SetIn(bytes.NewReader(data))
				var out bytes.Buffer
				root.SetOut(&out)
				require.NoError(t, root.ExecuteContext(t.Context()))
				var r reply
				require.NoError(t, json.Unmarshal(out.Bytes(), &r))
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
