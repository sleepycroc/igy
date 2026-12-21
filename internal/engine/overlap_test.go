package engine_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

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
