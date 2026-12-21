package engine_test

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/engine"
)

func TestJSONSpellings(t *testing.T) {
	const raw = "fake\"\\/\n\t<&>é🚀"
	forms, err := engine.JSONSpellings(raw)
	require.NoError(t, err)
	for _, want := range []string{
		`fake\"\\/\n\t\u003c\u0026\u003eé🚀`,
		`fake\"\\/\n\t<&>é🚀`,
		`fake\"\\\/\n\t<&>é🚀`,
		`fake\u0022\u005c\u002f\u000a\u0009\u003c\u0026\u003e\u00e9\ud83d\ude80`,
	} {
		require.Contains(t, forms, want)
	}
	for i, form := range forms {
		var decoded string
		require.NoError(t, json.Unmarshal([]byte(`"`+form+`"`), &decoded))
		require.Equal(t, raw, decoded)
		require.NotContains(t, forms[:i], form)
	}
}
