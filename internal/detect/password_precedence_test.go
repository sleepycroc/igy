package detect_test

import (
	"cmp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/detect"
)

// Use the same two passes as the engine. Assertions use source order;
// neither detector's raw candidate order is part of the contract.
func contextual(text string, opts detect.Options) []detect.Finding {
	existing := detect.Candidates(text, opts)
	found := detect.AddContext(text, existing, detect.ContextCandidates(text, opts))
	slices.SortStableFunc(found, func(a, b detect.Finding) int { return cmp.Compare(a.Start, b.Start) })
	return found
}

func TestPasswordContextPreservesExistingRanges(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		text, value string
		kind        detect.Kind
		registered  bool
	}{
		{`{"password":"prefix-Cedar83-suffix"}`, "Cedar83", detect.Key, true},
		{`pw Cedar83야`, "Cedar83", detect.Password, true},
		{`mysql --password Birch93`, "Birch93", detect.Name, true},
		{`pw Oak22`, "pw Oak", detect.Name, true},
		{`Authorization: Bearer alice@example.org`, "alice@example.org", detect.Email, false},
		{`postgres://u:-Violet73@db.example.org:5432/x`, "-Violet73@db.example.org", detect.Email, false},
		{`--password pre:010-0000-0000:post`, "010-0000-0000", detect.Phone, false},
		{`client --password="pre:ghp_Abcd:post"`, "ghp_Abcd", detect.Key, false},
		{`SECRET_BYPASS=Willow76`, "Willow76", detect.Key, false},
		{`export DB_PASSWORD=Frost88 API_KEY=Thyme7798Q`, "Frost88 API_KEY=Thyme7798Q", detect.Password, false},
	} {
		t.Run(tc.text, func(t *testing.T) {
			var opts detect.Options
			if tc.registered {
				opts.Registered = []detect.Registered{{Type: tc.kind, Normalized: tc.value}}
			}
			found := contextual(tc.text, opts)
			// Literal and normalized matches can describe the same name.
			// Preserve both candidates, not just the resolved winner.
			require.Equal(t, detect.Candidates(tc.text, opts), found)
			require.NotEmpty(t, found)
			require.Equal(t, tc.kind, found[0].Type)
			require.Equal(t, tc.registered, found[0].Registered)
			start := strings.Index(tc.text, tc.value)
			require.Equal(t, [2]int{start, start + len(tc.value)}, [2]int{found[0].Start, found[0].End})
		})
	}
}

func TestContextCannotReplaceOverlappingMainCandidates(t *testing.T) {
	const text = "export DB_PASSWORD=Acorn89 API_KEY=ghp_Ab7Ab7Ab7Ab7Ab7Ab7Ab7Ab7Ab7Ab7Ab7xXx"
	original := detect.Candidates(text, detect.Options{})
	require.Len(t, original, 2)
	require.Equal(t, detect.Password, original[0].Type)
	require.Equal(t, detect.Key, original[1].Type)
	require.Equal(t, original, contextual(text, detect.Options{}))
}

func TestPasswordContextFillsOnlyUncoveredPositions(t *testing.T) {
	const text = `pw Amber74예요 and pw Plum71`
	opts := detect.Options{Registered: []detect.Registered{{Type: detect.Password, Normalized: "Amber74"}}}
	got := contextual(text, opts)
	require.Len(t, got, 2)
	require.Equal(t, []detect.Finding{
		{Type: detect.Password, Start: 3, End: 10, Registered: true},
		{Type: detect.Password, Start: len(text) - 6, End: len(text)},
	}, got)
	opts.RegisteredOnly = true
	require.Equal(t, got[:1], contextual(text, opts))
}
