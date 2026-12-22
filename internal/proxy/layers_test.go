package proxy_test

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/config"
	"github.com/sleepycroc/igy/internal/proxy"
	"github.com/sleepycroc/igy/internal/vault"
)

// Review 20 R20-1: masking that renames two or more member names (new
// e-mails) keeps the record's shape whatever ids the handles get, so the
// request is forwarded with every record valid under every handle-id seed;
// members are never paired by the handles' own text.
func TestRenamedMembersDeterministic(t *testing.T) {
	contents := []string{
		`{"ann@example.invalid":1,"bob@example.invalid":"x"}` + "\n" + `{"n":2}`,
		`{"ann@example.invalid":true,"bob@example.invalid":"x"}` + "\n" + `{"n":2}`,
		`{"ann@example.invalid":[1],"bob@example.invalid":{"a":"x"}}` + "\n" + `[2]`,
		`{"ann@example.invalid":1,"bob@example.invalid":"x","cid@example.invalid":null}` + "\n" + `[2]`,
		`"{\"ann@example.invalid\":1,\"bob@example.invalid\":\"x\"}"`,
	}
	for seed := range uint64(40) {
		for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
			for _, path := range []string{anth, chat, resp} {
				t.Run(fmt.Sprint(seed, mode, path), func(t *testing.T) {
					f := seededSetup(t, seed)
					for _, content := range contents {
						sent, _ := f.post(exchange{mode: mode, path: path, body: userMessages(t, content), reply: `{}`})
						got := userContents(t, sent)
						require.Len(t, got, 1)
						require.NotContains(t, got[0], "@example.invalid")
						for _, line := range strings.Split(got[0], "\n") {
							if !strings.HasPrefix(line, "[igy] ") {
								require.True(t, json.Valid([]byte(line)), line)
							}
						}
					}
				})
			}
		}
	}
}

// seededSetup is a fixture over an empty vault whose handle ids come from
// a fixed seed.
func seededSetup(t *testing.T, seed uint64) *fixture {
	t.Helper()
	t.Setenv("IGY_HOME", t.TempDir())
	cfg, err := config.Load(t.Context())
	require.NoError(t, err)
	var key [32]byte
	key[0] = byte(seed)
	v, err := (vault.Options{Random: rand.NewChaCha8(key)}).Create(t.Context(), cfg.Paths.VaultDB, vault.Keys{})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, v.Close()) })
	return &fixture{t, v, "", "", cfg}
}
