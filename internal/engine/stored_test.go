package engine_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

func TestGStoredSpelling(t *testing.T) {
	for _, value := range []string{"demoSecret", "demoOpaque"} {
		t.Run(value, func(t *testing.T) { checkStoredSpelling(t, value) })
	}
}

func TestDirectMaskCoversEarlierLiteralOfDetectedAlias(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	h, err := f.v.GetOrCreate(ctx, vault.Entry{Type: token.EMAIL, Value: "user@example.org"})
	require.NoError(t, err)
	got, err := f.e.Mask(ctx, "hook", engine.ToolOutput, "see ...USER@example.org; use USER@example.org")
	require.NoError(t, err)
	require.Equal(t, "see ..."+h+"; use "+h, got.Text)
	require.Len(t, got.Notices, 1)
}

func TestStoredIndicatorBeforeRegistration(t *testing.T) {
	f := setup(t)
	const address = "prefix+demoSecret@example.invalid"
	m, err := f.e.Mask(t.Context(), "", engine.UserInput, address)
	require.NoError(t, err)
	h, err := token.Parse(m.Text)
	require.NoError(t, err)
	require.Equal(t, token.KEY, h.Type())
	requireRestricted(t, f.e, m.Text)
	r, err := f.e.Restore(t.Context(), "", exitcheck.Command{}, m.Text)
	require.NoError(t, err)
	require.Nil(t, r.Block)
	require.Equal(t, address, r.Text)
}

func checkStoredSpelling(t *testing.T, value string) {
	t.Helper()
	f := setup(t)
	ctx := t.Context()
	address := "prefix+" + value + "@example.invalid"
	// Reproduce an existing normalized EMAIL identity from before decision
	// 49. New demoSecret addresses now receive credential policy immediately.
	if value == "demoSecret" {
		for _, spelling := range []string{address, strings.ToLower(address)} {
			_, err := f.v.GetOrCreate(ctx, vault.Entry{Type: token.EMAIL, Value: spelling})
			require.NoError(t, err)
		}
	}
	old, err := f.e.Mask(ctx, "s", engine.UserInput, address)
	require.NoError(t, err)
	h, err := token.Parse(old.Text)
	require.NoError(t, err)
	require.Equal(t, token.EMAIL, h.Type())
	pw, err := f.v.GetOrCreate(ctx, vault.Entry{Type: token.PW, Value: value})
	require.NoError(t, err)
	alias, err := f.e.Mask(ctx, "s", engine.UserInput, strings.ToLower(address))
	require.NoError(t, err)
	require.Equal(t, old.Text, alias.Text)
	other, err := f.e.Mask(ctx, "s", engine.UserInput, "other@example.invalid")
	require.NoError(t, err)
	input := other.Text + " " + alias.Text
	for _, dst := range []exitcheck.Destination{exitcheck.File("code.go"), exitcheck.ExternalSend("mail")} {
		t.Run("restricted", func(t *testing.T) {
			r, restoreErr := f.e.Restore(t.Context(), "s", dst, input)
			require.NoError(t, restoreErr)
			require.Empty(t, r.Text)
			require.NotNil(t, r.Block)
			require.Equal(t, exitcheck.Denied, r.Block.Reason)
			require.Equal(t, h, r.Block.Token)
			require.Len(t, r.Notices, 1)
			require.NotContains(t, r.Notices[0], value)
			list, listErr := f.v.List(t.Context())
			require.NoError(t, listErr)
			for _, m := range list {
				require.True(t, m.LastAIOutput.IsZero())
			}
		})
	}
	allowed, err := f.e.Restore(ctx, "s", exitcheck.Command{}, old.Text)
	require.NoError(t, err)
	require.Equal(t, address, allowed.Text)
	require.NoError(t, f.v.Delete(ctx, pw))
	deleted, err := f.e.Restore(ctx, "s", exitcheck.Command{}, input)
	require.NoError(t, err)
	require.Empty(t, deleted.Text)
	require.NotNil(t, deleted.Block)
	require.Equal(t, exitcheck.Tombstone, deleted.Block.Reason)
	require.Equal(t, h, deleted.Block.Token)
}
