package engine_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/token"
)

func TestMainCredentialOwnsRepeatedValue(t *testing.T) {
	const value = "Raven73"
	const assignment = "API_KEY=" + value
	const option = "client --password " + value
	for _, input := range [][]string{
		{option + "\n" + assignment},
		{assignment + "\n" + option},
		{option, assignment},
		{assignment, option},
		{"bare " + value, option, assignment},
		{"pw " + value + "야", "Authorization: Bearer " + value, assignment},
		{`{"password":"Raven73"}`, "SECRET_BYPASS=Raven73"},
		{"Authorization: Bearer Raven73\nAPI_KEY=Raven73"},
		{"client --password Raven73\nTOKEN=Raven73"},
	} {
		t.Run(strings.Join(input, " | "), func(t *testing.T) {
			f := setup(t)
			ctx := t.Context()
			results, err := f.e.MaskBatch(ctx, "s", engine.UserInput, input)
			require.NoError(t, err)
			entries, err := f.v.List(ctx)
			require.NoError(t, err)
			require.Len(t, entries, 1)
			require.Equal(t, token.KEY, entries[0].Type)
			h := entries[0].Token
			for i, text := range input {
				require.Equal(t, strings.ReplaceAll(text, value, h), results[i].Text)
			}
			replay, err := f.e.Mask(ctx, "s", engine.UserInput, value)
			require.NoError(t, err)
			require.Equal(t, h, replay.Text)
		})
	}
}

func TestMainCredentialOwnsDirectMask(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	result, err := f.e.MaskOutside(ctx, "", engine.ModelBound, "client --password Raven73\nAPI_KEY=Raven73", nil)
	require.NoError(t, err)
	entries, err := f.v.List(ctx)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, token.KEY, entries[0].Type)
	h := entries[0].Token
	require.Equal(t, "client --password "+h+"\nAPI_KEY="+h, result.Text)
}
