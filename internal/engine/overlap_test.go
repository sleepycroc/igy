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

func TestGateNested(t *testing.T) {
	const full = "ghp_SHORTabcdefghijklmnopqrstuvwxyz12345"
	for _, mode := range []string{"source", "external", "ignored-outer", "registered-outer"} {
		t.Run(mode, func(t *testing.T) {
			f := setup(t)
			ctx := t.Context()
			key, err := f.e.Mask(ctx, "a", engine.UserInput, full)
			require.NoError(t, err)
			tok, err := token.Parse(key.Text)
			require.NoError(t, err)
			require.Equal(t, token.KEY, tok.Type())
			input := full + "@example.invalid"
			direct, err := f.e.Restore(ctx, "", exitcheck.ExternalSend("mail"), key.Text)
			require.NoError(t, err)
			require.Empty(t, direct.Text)
			require.NotNil(t, direct.Block)
			require.Equal(t, exitcheck.Denied, direct.Block.Reason)
			if mode == "ignored-outer" {
				require.NoError(t, f.v.Ignore(ctx, token.EMAIL, input))
				ignored, ignoreErr := f.v.Ignored(ctx, token.KEY, full)
				require.NoError(t, ignoreErr)
				require.False(t, ignored)
			}
			if mode == "registered-outer" {
				_, addErr := f.v.GetOrCreate(ctx, vault.Entry{Type: token.EMAIL, Value: input})
				require.NoError(t, addErr)
			}
			m, err := f.e.Mask(ctx, "b", engine.UserInput, input)
			require.NoError(t, err)
			require.NotContains(t, m.Text, full)
			var dst exitcheck.Destination = exitcheck.ExternalSend("mail")
			if mode == "source" {
				dst = exitcheck.File("code.go")
			}
			r, err := f.e.Restore(ctx, "", dst, m.Text)
			require.NoError(t, err)
			require.Empty(t, r.Text)
			require.NotNil(t, r.Block)
			require.Equal(t, exitcheck.Denied, r.Block.Reason)
			allowed, err := f.e.Restore(ctx, "", exitcheck.Command{}, m.Text)
			require.NoError(t, err)
			require.Equal(t, input, allowed.Text)
		})
	}
}

func TestGateExactIgnore(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	const value = "demo@example.invalid"
	h, err := f.v.GetOrCreate(ctx, vault.Entry{Type: token.PW, Value: value})
	require.NoError(t, err)
	require.NoError(t, f.v.Ignore(ctx, token.PW, value))
	ignored, err := f.v.Ignored(ctx, token.PW, value)
	require.NoError(t, err)
	require.True(t, ignored)
	m, err := f.e.Mask(ctx, "b", engine.UserInput, value)
	require.NoError(t, err)
	require.Equal(t, value, m.Text)
	require.Empty(t, m.Notices)
	list, err := f.v.List(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, h, list[0].Token)
	require.True(t, list[0].LastUserInput.IsZero())
	other, err := f.e.Mask(ctx, "b", engine.UserInput, "Demo@example.invalid")
	require.NoError(t, err)
	require.NotContains(t, other.Text, "Demo@example.invalid")
	require.NoError(t, f.v.Delete(ctx, h))
	deleted, err := f.e.Mask(ctx, "b", engine.UserInput, value)
	require.NoError(t, err)
	require.Equal(t, engine.DeletedMarker, deleted.Text)
}

func TestNestedPasswordCannotOverrideNormalizedDeletion(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	const value = "fakeSecret"
	_, err := f.v.GetOrCreate(ctx, vault.Entry{Type: token.PW, Value: value})
	require.NoError(t, err)
	const address = "prefix+fakeSecret@example.invalid"
	h, err := f.v.GetOrCreate(ctx, vault.Entry{Type: token.EMAIL, Value: address})
	require.NoError(t, err)
	require.NoError(t, f.v.Delete(ctx, h))
	m, err := f.e.Mask(ctx, "s", engine.UserInput, "prefix+fakeSecret@EXAMPLE.INVALID")
	require.NoError(t, err)
	require.Equal(t, engine.DeletedMarker, m.Text)
	require.Len(t, m.Notices, 1)
	require.Contains(t, m.Notices[0], "[igy] blocked:")
}

func TestOverlappingDenialsCountWindowsNotUnions(t *testing.T) {
	for _, tc := range []struct {
		text   string
		values []string
	}{
		{"abababa", []string{"ababa"}},
		{"redOrangeBlue", []string{"redOrange", "OrangeBlue"}},
	} {
		t.Run(tc.text, func(t *testing.T) {
			f := setup(t)
			ctx := t.Context()
			for _, value := range tc.values {
				h, err := f.v.GetOrCreate(ctx, vault.Entry{Type: token.PW, Value: value})
				require.NoError(t, err)
				require.NoError(t, f.v.Delete(ctx, h))
			}
			m, err := f.e.Mask(ctx, "s", engine.UserInput, "앞"+tc.text+"뒤")
			require.NoError(t, err)
			require.Equal(t, "앞"+engine.DeletedMarker+"뒤", m.Text)
			require.Len(t, m.Notices, 2)
			for _, line := range m.Notices {
				require.True(t, strings.HasPrefix(line, "[igy] blocked:"))
			}
		})
	}
}
