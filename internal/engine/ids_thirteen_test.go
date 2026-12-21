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

func TestThirteenIDs(t *testing.T) {
	const address = "agent@example.invalid"
	for _, wire := range []string{
		"⟦EMAIL:pw00U⟧", "⟦EMAIL:passG⟧", "⟦EMAIL:pw00V⟧", "⟦EMAIL:pw00U",
		"EMAIL:pw00U⟧", "⟦EMAIL:pw00", "⟦EMAIL:abcdX⟧",
	} {
		t.Run(wire, func(t *testing.T) {
			f := setup(t)
			ctx := t.Context()
			h, err := f.v.GetOrCreate(ctx, vault.Entry{Type: token.EMAIL, Value: address, Label: "known"})
			require.NoError(t, err)
			if _, parseErr := token.Parse(wire); parseErr == nil {
				res, resolveErr := f.v.Resolve(ctx, wire)
				require.NoError(t, resolveErr)
				require.Equal(t, vault.Unknown, res.Status)
			}
			r, err := f.e.Restore(ctx, "", exitcheck.ExternalSend("mail"), h+" "+wire)
			require.NoError(t, err)
			require.Empty(t, r.Text)
			require.NotNil(t, r.Block)
			info, err := f.e.Annotate(ctx, "", wire+" "+h)
			require.NoError(t, err)
			require.NoError(t, f.v.Ignore(ctx, token.EMAIL, address))
			m, err := f.e.Mask(ctx, "", engine.ModelBound, wire+" "+address)
			require.NoError(t, err)
			if wire == "⟦EMAIL:abcdX⟧" {
				require.Equal(t, wire+" "+address, m.Text)
				require.Contains(t, strings.Join(info, " "), "= email")
				return
			}
			require.Equal(t, wire+" "+h, m.Text)
			require.Contains(t, strings.Join(info, " "), "= password")
			require.Equal(t, token.PW, exitcheck.ScanFields(wire).Kind(0))
		})
	}
	for _, label := range []string{"samplefake42", "session", "sig"} {
		t.Run(label, func(t *testing.T) {
			f := setup(t)
			ctx := t.Context()
			id, err := token.Generate(token.EMAIL, label, strings.NewReader("aaaa"))
			require.NoError(t, err)
			wire := token.Format(id)
			h, err := f.v.GetOrCreate(ctx, vault.Entry{Type: token.PW, Value: label})
			require.NoError(t, err)
			res, err := f.v.Resolve(ctx, wire)
			require.NoError(t, err)
			require.Equal(t, vault.Unknown, res.Status)
			m, err := f.e.Mask(ctx, "", engine.ModelBound, wire)
			require.NoError(t, err)
			require.Equal(t, strings.Replace(wire, label, h, 1), m.Text)
			require.Len(t, m.Notices, 1)
		})
	}
}

func TestThirteenDeletedID(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	opts := vault.Options{Random: io.MultiReader(bytes.NewReader([]byte{25, 32, 0, 0}), rand.Reader)}
	v, err := opts.Open(ctx, f.cfg.Paths.VaultDB, master)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, v.Close()) })
	dead, err := v.GetOrCreate(ctx, vault.Entry{Type: token.EMAIL, Value: "gone@example.invalid"})
	require.NoError(t, err)
	require.Equal(t, "⟦EMAIL:pw00U⟧", dead)
	require.NoError(t, v.Delete(ctx, dead))
	const address = "agent@example.invalid"
	require.NoError(t, v.Ignore(ctx, token.EMAIL, address))
	m, err := f.e.Mask(ctx, "", engine.ModelBound, dead+" "+address)
	require.NoError(t, err)
	require.NotContains(t, m.Text, address)
}
