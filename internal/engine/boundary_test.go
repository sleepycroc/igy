package engine_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/config"
	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

func TestDeletedOpaqueValueWinsOverIgnoreAndOverlappingKey(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	const value = "fakeOpaque"
	h, err := f.v.GetOrCreate(ctx, vault.Entry{Type: token.PW, Value: value})
	require.NoError(t, err)
	raw := "앞" + value + "뒤"
	live, err := f.e.Mask(ctx, "s", engine.ModelBound, raw)
	require.NoError(t, err)
	require.Equal(t, "앞"+h+"뒤", live.Text)
	require.NoError(t, f.v.Ignore(ctx, token.PW, value))
	require.NoError(t, f.v.Delete(ctx, h))

	for range 2 {
		m, maskErr := f.e.Mask(ctx, "s", engine.ModelBound, raw+" ghp_"+value+"suffix")
		require.NoError(t, maskErr)
		require.Equal(t, "앞"+engine.DeletedMarker+"뒤 "+engine.DeletedMarker, m.Text)
		require.Len(t, m.Notices, 2)
		for _, line := range m.Notices {
			require.Contains(t, line, "[igy] blocked:")
			require.NotContains(t, line, value)
		}
		r, restoreErr := f.e.Restore(ctx, "s", exitcheck.Command{}, m.Text)
		require.NoError(t, restoreErr)
		require.NotNil(t, r.Block)
		require.Empty(t, r.Text)
		require.Equal(t, exitcheck.Tombstone, r.Block.Reason)
		require.Equal(t, m.Notices, r.Notices)
	}
	list, err := f.v.List(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, h, list[0].Token)
	require.False(t, list[0].DeletedAt.IsZero())
}

func TestEveryUnusableOccurrenceWarnsWithoutEchoOrPartialRestore(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	live, err := f.v.GetOrCreate(ctx, vault.Entry{Type: token.PW, Value: ` "fake exact" `})
	require.NoError(t, err)
	dead, err := f.v.GetOrCreate(ctx, vault.Entry{Type: token.EMAIL, Value: "dead@example.invalid"})
	require.NoError(t, err)
	require.NoError(t, f.v.Delete(ctx, dead))
	const invalid = "⟦KEY:fake@example.invalid⟧"
	const missing = "⟦KEY:openai_test_7f3aQ⟧"
	bad := strings.Join([]string{dead, missing, invalid}, " ")
	for range 2 {
		lines, infoErr := f.e.Annotate(ctx, "one", bad)
		require.NoError(t, infoErr)
		require.Len(t, lines, 3)
		result, restoreErr := f.e.Restore(ctx, "one", exitcheck.Command{}, live+" "+bad)
		require.NoError(t, restoreErr)
		require.Empty(t, result.Text)
		require.NotNil(t, result.Block)
		require.Equal(t, exitcheck.Tombstone, result.Block.Reason)
		require.Len(t, result.Notices, 3)
		for _, line := range append(lines, result.Notices...) {
			require.Contains(t, line, "[igy] blocked:")
			require.NotContains(t, line, "fake")
		}
	}
	list, err := f.v.List(ctx)
	require.NoError(t, err)
	for _, m := range list {
		require.True(t, m.LastAIOutput.IsZero())
	}
}

func TestPlaceholderSuggestsOnlyMatchingLiveProvider(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	key, err := f.e.Mask(ctx, "", engine.UserInput, "ghp_FAKE")
	require.NoError(t, err)
	other, err := f.e.Mask(ctx, "", engine.UserInput, "sk-proj-FAKE")
	require.NoError(t, err)
	result, err := f.e.Restore(ctx, "", exitcheck.Command{}, "GITHUB_TOKEN=xxx")
	require.NoError(t, err)
	require.NotNil(t, result.Block)
	require.Equal(t, exitcheck.Placeholder, result.Block.Reason)
	require.Len(t, result.Notices, 1)
	require.Contains(t, result.Notices[0], key.Text)
	require.NotContains(t, result.Notices[0], other.Text)
}

func TestNormalizedDenialOverridesIgnore(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	const value = "fake@example.invalid"
	const upper = "FAKE@EXAMPLE.INVALID"
	require.NoError(t, f.v.Ignore(ctx, token.EMAIL, value))
	visible, err := f.e.Mask(ctx, "s", engine.UserInput, upper)
	require.NoError(t, err)
	require.Equal(t, upper, visible.Text)
	require.Empty(t, visible.Notices)
	entries, err := f.v.List(ctx)
	require.NoError(t, err)
	require.Empty(t, entries)

	h, err := f.v.GetOrCreate(ctx, vault.Entry{Type: token.EMAIL, Value: value})
	require.NoError(t, err)
	require.NoError(t, f.v.Delete(ctx, h))
	blocked, err := f.e.Mask(ctx, "s", engine.UserInput, upper)
	require.NoError(t, err)
	require.Equal(t, engine.DeletedMarker, blocked.Text)
	require.Len(t, blocked.Notices, 1)
}

func TestInvalidConfigNeverCreatesEngine(t *testing.T) {
	f := setup(t)
	f.cfg.Policy.AllowedPaths = append(f.cfg.Policy.AllowedPaths, "../relative")
	for _, cfg := range []config.Config{{}, f.cfg} {
		e, err := engine.New(cfg, f.v)
		require.ErrorIs(t, err, config.ErrInvalidConfig)
		require.Nil(t, e)
	}
}

func TestExistingHandleSurvivesRegisteredLabelSubstring(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	h, err := f.v.GetOrCreate(ctx, vault.Entry{Type: token.KEY, Value: "fake-opaque-key", Label: "sandbox"})
	require.NoError(t, err)
	pw, err := f.v.GetOrCreate(ctx, vault.Entry{Type: token.PW, Value: "sandbox"})
	require.NoError(t, err)
	m, err := f.e.Mask(ctx, "", engine.ModelBound, h+" sandbox")
	require.NoError(t, err)
	require.Equal(t, h+" "+pw, m.Text)
}
