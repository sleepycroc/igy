package engine_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

func TestGOverlap(t *testing.T) {
	const (
		key  = "ghp_SHORTabcdefghijklmnopqrstuvwxyz12345"
		card = "4111111111111111"
		pw   = "demoSecret"
	)
	for _, tc := range []struct {
		name, input string
		want        token.Type
	}{
		{"registered-neighbor", key + "+" + pw + "@example.invalid", token.KEY},
		{"registered-neighbor-card", card + "+" + pw + "@example.invalid", token.KEY},
		{"neutral-neighbor-card", card + "+demoOpaque@example.invalid", token.PW},
		{"first-seen", key + "@example.invalid", token.KEY},
		{"first-seen-ignored-outer", key + "@example.invalid", token.KEY},
		{"prefix-in-email", key + "@example.invalid", token.KEY},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t)
			ctx := t.Context()
			switch tc.name {
			case "registered-neighbor", "registered-neighbor-card":
				_, err := f.v.GetOrCreate(ctx, vault.Entry{Type: token.PW, Value: pw})
				require.NoError(t, err)
			case "neutral-neighbor-card":
				_, err := f.v.GetOrCreate(ctx, vault.Entry{Type: token.PW, Value: "demoOpaque"})
				require.NoError(t, err)
			case "first-seen-ignored-outer":
				require.NoError(t, f.v.Ignore(ctx, token.EMAIL, tc.input))
			case "prefix-in-email":
				_, err := f.v.GetOrCreate(ctx, vault.Entry{Type: token.KEY, Value: "ghp_SHORT"})
				require.NoError(t, err)
				require.NoError(t, f.v.Ignore(ctx, token.KEY, "ghp_SHORT"))
			}
			m, err := f.e.Mask(ctx, "s", engine.UserInput, tc.input)
			require.NoError(t, err)
			for _, value := range []string{key, pw, card, "demoOpaque"} {
				require.NotContains(t, m.Text, value)
				for _, n := range m.Notices {
					require.NotContains(t, n, value)
				}
			}
			h, err := token.Parse(m.Text)
			require.NoError(t, err)
			require.Equal(t, tc.want, h.Type())
			requireRestricted(t, f.e, m.Text)
			r, err := f.e.Restore(ctx, "s", exitcheck.Command{}, m.Text)
			require.NoError(t, err)
			require.Nil(t, r.Block)
			require.Equal(t, tc.input, r.Text)
		})
	}
}

func requireRestricted(t *testing.T, e *engine.Engine, text string) {
	t.Helper()
	for _, dst := range []exitcheck.Destination{exitcheck.File("code.go"), exitcheck.ExternalSend("mail")} {
		r, err := e.Restore(t.Context(), "s", dst, text)
		require.NoError(t, err)
		require.Empty(t, r.Text)
		require.NotNil(t, r.Block)
		require.Equal(t, exitcheck.Denied, r.Block.Reason)
	}
}

func TestTransitiveOverlapsKeepAdjacentPasswordSeparate(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	const chain = "fakeLeftMiddleRight"
	for _, entry := range []vault.Entry{
		{Type: token.PW, Value: "fakeLeft"},
		{Type: token.KEY, Value: "LeftMiddle"},
		{Type: token.PW, Value: "MiddleRight"},
	} {
		_, err := f.v.GetOrCreate(ctx, entry)
		require.NoError(t, err)
		require.NoError(t, f.v.Ignore(ctx, entry.Type, entry.Value))
	}
	const tail = "fakeTail"
	adjacent, err := f.v.GetOrCreate(ctx, vault.Entry{Type: token.PW, Value: tail})
	require.NoError(t, err)

	// All three members are ignored, but the union itself was never ignored.
	input := "앞" + chain + tail + "뒤"
	m, err := f.e.Mask(ctx, "s", engine.ModelBound, input)
	require.NoError(t, err)
	spans := token.Scan(m.Text)
	require.Len(t, spans, 2)
	require.NoError(t, spans[0].Err)
	require.Equal(t, token.KEY, spans[0].Token.Type())
	require.Equal(t, "앞"+token.Format(spans[0].Token)+adjacent+"뒤", m.Text)
	requireRestricted(t, f.e, m.Text)
	r, err := f.e.Restore(ctx, "s", exitcheck.Command{}, m.Text)
	require.NoError(t, err)
	require.Equal(t, input, r.Text)
}
