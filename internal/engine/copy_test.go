package engine_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/token"
)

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
