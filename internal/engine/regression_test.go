package engine_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

func TestRegisteredPrefixCannotExposeLongerKey(t *testing.T) {
	for _, mode := range []string{"ignored", "live", "deleted"} {
		t.Run(mode, func(t *testing.T) {
			f := setup(t)
			ctx := t.Context()
			const short = "ghp_SHORT"
			full := short + "abcdefghijklmnopqrstuvwxyz12345"
			prefix, err := f.e.Mask(ctx, "", engine.ToolOutput, short)
			require.NoError(t, err)
			if mode != "live" {
				require.NoError(t, f.v.Ignore(ctx, token.KEY, short))
				visible, maskErr := f.e.Mask(ctx, "", engine.UserInput, short)
				require.NoError(t, maskErr)
				require.Equal(t, short, visible.Text)
			}
			if mode == "deleted" {
				require.NoError(t, f.v.Delete(ctx, prefix.Text))
			}
			text := "앞 " + full + " 뒤"
			result, err := f.e.Mask(ctx, "", engine.UserInput, text)
			require.NoError(t, err)
			if mode == "deleted" {
				require.Equal(t, "앞 "+engine.DeletedMarker+" 뒤", result.Text)
				return
			}
			h, err := f.v.Lookup(ctx, token.KEY, full)
			require.NoError(t, err)
			require.NotEqual(t, prefix.Text, h)
			require.Equal(t, "앞 "+h+" 뒤", result.Text)
			restored, err := f.e.Restore(ctx, "", exitcheck.Command{}, result.Text)
			require.NoError(t, err)
			require.Equal(t, text, restored.Text)
		})
	}
}

func TestMixedRefusalsPreserveFieldContextAndOrder(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	live, err := f.v.GetOrCreate(ctx, vault.Entry{Type: token.PW, Value: "fake-value"})
	require.NoError(t, err)
	for _, tc := range []struct {
		text string
		want []exitcheck.Reason
	}{
		{"GITHUB_TOKEN=xxx [KEY:typo]", []exitcheck.Reason{exitcheck.Placeholder, exitcheck.NearMiss}},
		{"[KEY:typo] GITHUB_TOKEN=xxx", []exitcheck.Reason{exitcheck.NearMiss, exitcheck.Placeholder}},
		{"[KEY:typo] xxx", []exitcheck.Reason{exitcheck.NearMiss, exitcheck.Placeholder}},
	} {
		t.Run(tc.text, func(t *testing.T) {
			r, restoreErr := f.e.Restore(ctx, "", exitcheck.Command{}, live+" "+tc.text)
			require.NoError(t, restoreErr)
			require.Empty(t, r.Text)
			require.NotNil(t, r.Block)
			require.Equal(t, tc.want[0], r.Block.Reason)
			require.Len(t, r.Notices, len(tc.want))
			for i, reason := range tc.want {
				require.Contains(t, r.Notices[i], string(reason))
			}
		})
	}
	list, err := f.v.List(ctx)
	require.NoError(t, err)
	require.True(t, list[0].LastAIOutput.IsZero())
}

func TestNoticesFollowCurrentMetadataWithoutRenaming(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	const value = "fakeOpaqueKey"
	h, err := f.v.GetOrCreate(ctx, vault.Entry{Type: token.KEY, Value: value, Provider: "openai", Label: "openai test"})
	require.NoError(t, err)
	for _, tc := range []struct{ label, provider, purpose string }{
		{"openai test", "OpenAI", "test"},
		{"stripe prod\nprivate-note", "Stripe", "prod"},
		{"", "OpenAI", ""},
	} {
		t.Run(tc.provider+tc.purpose, func(t *testing.T) {
			require.NoError(t, f.v.SetLabel(ctx, h, tc.label))
			session := engine.Session(t.Name())
			m, maskErr := f.e.Mask(ctx, session, engine.UserInput, "GITHUB_TOKEN="+value)
			require.NoError(t, maskErr)
			require.Equal(t, "GITHUB_TOKEN="+h, m.Text)
			info, infoErr := f.e.Annotate(ctx, session, h)
			require.NoError(t, infoErr)
			require.Len(t, info, 1)
			require.Len(t, m.Notices, 1)
			for _, line := range []string{info[0], m.Notices[0]} {
				require.Contains(t, line, tc.provider+" key")
				require.Contains(t, line, h)
				require.NotContains(t, line, value)
				require.NotContains(t, line, "private-note")
				if tc.purpose != "" {
					require.Contains(t, line, ", "+tc.purpose)
				}
			}
		})
	}
}
