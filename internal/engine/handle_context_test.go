package engine_test

import (
	"bytes"
	"crypto/rand"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

func TestPersonalHandleContext(t *testing.T) {
	const address = "agent@example.invalid"
	// The check character for 059p is W, completing "pw" across the boundary.
	for _, id := range []string{"abcd", "pw00", "0key", "sig0", "auth", "pass", "059p"} {
		t.Run(id, func(t *testing.T) {
			f := setup(t)
			ctx := t.Context()
			// Inject the four base-36 draws only. Vault creation and nonce
			// generation still use independent system randomness.
			draws := make([]byte, len(id))
			for i, r := range id {
				draws[i] = byte(strings.IndexRune("0123456789abcdefghijklmnopqrstuvwxyz", r))
			}
			opts := vault.Options{Random: io.MultiReader(bytes.NewReader(draws), rand.Reader)}
			v, err := opts.Open(ctx, f.cfg.Paths.VaultDB, master)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, v.Close()) })
			e, err := engine.New(f.cfg, v)
			require.NoError(t, err)
			m, err := e.Mask(ctx, "", engine.ToolOutput, address)
			require.NoError(t, err)
			require.Contains(t, m.Text, "⟦EMAIL:"+id)
			plain, err := e.Restore(ctx, "", exitcheck.ExternalSend("mail"), m.Text)
			require.NoError(t, err)
			t.Logf("wire=%s block=%v", m.Text, plain.Block)
			require.Nil(t, plain.Block)
			require.Equal(t, address, plain.Text)
			info, err := e.Annotate(ctx, "", m.Text)
			require.NoError(t, err)
			require.Len(t, info, 1)
			require.Contains(t, info[0], "= email")

			require.NoError(t, v.Ignore(ctx, token.EMAIL, address))
			body := m.Text + " " + address
			replayed, err := e.Mask(ctx, "", engine.ModelBound, body)
			require.NoError(t, err)
			require.Equal(t, body, replayed.Text)
			requireCredentialPolicy(t, e, `{"s\u0069g":"`+m.Text+`"}`)
			requireCredentialPolicy(t, e, "PASSWORD="+m.Text)
		})
	}
}
