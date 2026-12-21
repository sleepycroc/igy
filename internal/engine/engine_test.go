package engine_test

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/config"
	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/keystore"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

type fixture struct {
	now time.Time
	v   *vault.Vault
	e   *engine.Engine
	cfg config.Config
}

var master = keystore.WrappingKey{1}

func setup(t *testing.T) *fixture {
	t.Helper()
	t.Setenv("IGY_HOME", t.TempDir())
	cfg, err := config.Load(t.Context())
	require.NoError(t, err)
	cfg.Policy.AllowedPaths = []string{filepath.Join(cfg.Paths.Home, "allowed")}
	f := &fixture{cfg: cfg, now: time.Unix(100, 0).UTC()}
	opts := vault.Options{Now: func() time.Time { return f.now }}
	f.v, err = opts.Create(t.Context(), cfg.Paths.VaultDB, vault.Keys{Master: master, Recovery: keystore.WrappingKey{2}})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, f.v.Close()) })
	f.e, err = engine.New(cfg, f.v)
	require.NoError(t, err)
	return f
}

func TestRoundTripFiveKindsAtAllowedDestinations(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	values := []string{"ghp_" + strings.Repeat("FAKE", 9), "Fake@example.invalid", "010-0000-0000", "201001-3000000", "4111-1111-1111-1111"}
	text := "시작 " + strings.Join(values, " / ") + " 끝"
	masked, err := f.e.Mask(ctx, "one", engine.UserInput, text)
	require.NoError(t, err)
	spans := token.Scan(masked.Text)
	require.Len(t, spans, len(values))
	require.Len(t, masked.Notices, len(values))
	for i, kind := range []token.Type{token.KEY, token.EMAIL, token.PHONE, token.RRN, token.CARD} {
		require.NoError(t, spans[i].Err)
		require.Equal(t, kind, spans[i].Token.Type())
		require.NotContains(t, masked.Text, values[i])
		require.NotContains(t, strings.Join(masked.Notices, ""), values[i])
	}
	info, err := f.e.Annotate(ctx, "one", masked.Text)
	require.NoError(t, err)
	require.Len(t, info, len(values))
	require.Contains(t, info[0], "GitHub key, format OK")
	inputTime := f.now
	f.now = f.now.Add(time.Minute)
	for _, dst := range []exitcheck.Destination{exitcheck.Command{}, exitcheck.File(".env"), exitcheck.File(f.cfg.Policy.AllowedPaths[0])} {
		result, restoreErr := f.e.Restore(ctx, "one", dst, masked.Text)
		require.NoError(t, restoreErr)
		require.Nil(t, result.Block)
		require.Equal(t, text, result.Text)
		require.Len(t, result.Notices, len(values))
		for _, v := range values {
			require.NotContains(t, strings.Join(result.Notices, ""), v)
			require.NotContains(t, strings.Join(info, ""), v)
		}
	}
	list, err := f.v.List(ctx)
	require.NoError(t, err)
	require.Len(t, list, len(values))
	for _, m := range list {
		require.Equal(t, inputTime, m.LastUserInput)
		require.Equal(t, f.now, m.LastAIOutput)
	}
}

func TestSeparateConnectionsShareTokensAndNoticeClaims(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	other, err := (vault.Options{}).Open(ctx, f.cfg.Paths.VaultDB, master)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, other.Close()) })
	second, err := engine.New(f.cfg, other)
	require.NoError(t, err)
	const value = "ghp_FAKE"
	var handle string
	for _, step := range []struct {
		e       *engine.Engine
		session engine.Session
		want    int
	}{
		{f.e, "one", 1},
		{second, "one", 0},
		{second, "two", 1},
		{f.e, "two", 0},
		{f.e, "", 1},
		{second, "", 1},
	} {
		m, maskErr := step.e.Mask(ctx, step.session, engine.ToolOutput, value)
		require.NoError(t, maskErr)
		if handle == "" {
			_, parseErr := token.Parse(m.Text)
			require.NoError(t, parseErr)
			handle = m.Text
		}
		require.Equal(t, handle, m.Text)
		require.Len(t, m.Notices, step.want)
		lines, infoErr := step.e.Annotate(ctx, step.session, handle)
		require.NoError(t, infoErr)
		require.Len(t, lines, step.want)
		if step.want == 1 {
			require.Contains(t, m.Notices[0], "[igy] masked:")
			require.Contains(t, lines[0], "[igy] token info:")
			require.Contains(t, lines[0], "truncated")
		}
		result, restoreErr := step.e.Restore(ctx, step.session, exitcheck.Command{}, handle)
		require.NoError(t, restoreErr)
		require.Equal(t, value, result.Text)
		require.Len(t, result.Notices, 1)
		require.Contains(t, result.Notices[0], "[igy] restored:")
		blocked, blockErr := step.e.Restore(ctx, step.session, exitcheck.ExternalSend(value), handle)
		require.NoError(t, blockErr)
		require.Empty(t, blocked.Text)
		require.NotNil(t, blocked.Block)
		require.Equal(t, exitcheck.Denied, blocked.Block.Reason)
		require.Len(t, blocked.Notices, 1)
		require.Contains(t, blocked.Notices[0], "[igy] blocked:")
		require.NotContains(t, blocked.Notices[0], value)
	}
	list, err := other.List(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.True(t, list[0].LastUserInput.IsZero())
}
