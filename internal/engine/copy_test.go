package engine_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
)

func TestFreshCopyMatrix(t *testing.T) {
	const lower = "fake7@example.invalid"
	for _, original := range []string{lower, "FAKE7@Example.invalid"} {
		for _, sep := range []string{`\`, "/", ":"} {
			for _, affix := range []string{"%s_backup", "prefix%s_backup", "...prefix%s"} {
				for _, reverse := range []bool{false, true} {
					name := fmt.Sprintf("%s/%q/%s/reverse=%t", original, sep, affix, reverse)
					t.Run(name, func(t *testing.T) {
						f := setup(t)
						ctx := t.Context()
						use, copyOf := "use "+original, "dir"+sep+fmt.Sprintf(affix, lower)
						if reverse {
							use, copyOf = copyOf, use
						}
						input := use + "; " + copyOf
						for range 2 {
							got, err := f.e.Mask(ctx, "", engine.UserInput, input)
							require.NoError(t, err)
							h, err := f.v.Lookup(ctx, token.EMAIL, original)
							require.NoError(t, err)
							require.Equal(t, strings.NewReplacer(original, h, lower, h).Replace(input), got.Text)
							restored, err := f.e.Restore(ctx, "", exitcheck.Command{}, got.Text)
							require.NoError(t, err)
							require.Nil(t, restored.Block)
							require.Equal(t, strings.ReplaceAll(input, lower, original), restored.Text)
						}
					})
				}
			}
		}
	}
}

func TestFreshNormalizedPhone(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	for range 2 {
		got, err := f.e.MaskBatch(ctx, "", engine.ModelBound, []string{"prior +821012345678_backup", "use 010-1234-5678"})
		require.NoError(t, err)
		h, err := f.v.Lookup(ctx, token.PHONE, "010-1234-5678")
		require.NoError(t, err)
		require.Equal(t, "prior "+h+"_backup", got[0].Text)
		require.Equal(t, "use "+h, got[1].Text)
	}
}
