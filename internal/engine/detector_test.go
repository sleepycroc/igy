package engine_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

// Review 15 R15-2: the detectors for new values never see the bytes of a
// number token, while saved values are still matched over every byte.
func TestDetectorNeverSeesNumberTokens(t *testing.T) {
	f := setup(t)
	pw, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: "4000056655665556"})
	require.NoError(t, err)
	var seen []string
	e := f.e.WithDetector(func(text string, opts detect.Options) []detect.Finding {
		if !opts.RegisteredOnly {
			seen = append(seen, text)
		}
		return detect.Candidates(text, opts)
	})
	const unsaved, saved = "4111111111111111", "4000056655665556"
	text := `[` + unsaved + `,"new@example.invalid",` + saved + `]`
	numbers := make([]vault.Span, 0, 2)
	for _, number := range []string{unsaved, saved} {
		start := strings.Index(text, number)
		numbers = append(numbers, vault.Span{Start: start, End: start + len(number)})
	}
	r, err := e.MaskOutside(t.Context(), "", engine.ModelBound, text, numbers)
	require.NoError(t, err)
	require.NotEmpty(t, seen)
	for _, input := range seen {
		require.NotContains(t, input, unsaved)
		require.NotContains(t, input, saved)
	}
	require.Contains(t, r.Text, unsaved)
	require.NotContains(t, r.Text, "new@example.invalid")
	require.Contains(t, r.Text, pw)
}
