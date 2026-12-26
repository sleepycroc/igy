package engine_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/token"
)

func TestOriginalOwnsPrefixBeforeContext(t *testing.T) {
	const option = "client --password Orchid734"
	const assignment = "API_KEY=Orchid73"
	for _, input := range [][]string{{option + "\n" + assignment}, {option, assignment}} {
		t.Run(strings.Join(input, "/"), func(t *testing.T) {
			f := setup(t)
			got, err := f.e.MaskBatch(t.Context(), "", engine.UserInput, input)
			require.NoError(t, err)
			list, err := f.v.List(t.Context())
			require.NoError(t, err)
			require.Len(t, list, 1)
			require.Equal(t, token.KEY, list[0].Type)
			for i, text := range input {
				require.Equal(t, strings.ReplaceAll(text, "Orchid73", list[0].Token), got[i].Text)
			}
		})
	}
}
