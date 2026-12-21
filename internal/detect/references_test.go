package detect_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/detect"
)

func TestLiteralKeySurvivesReferenceFiltering(t *testing.T) {
	t.Parallel()
	const literal = "vZ7T!" + "$mB9Kr2xQpN4"
	for _, tc := range []struct {
		name, text, value string
		registered        bool
	}{
		{"export", "export API_KEY='" + literal + "'", literal, true},
		{"JSON", `{"token":"` + literal + `"}`, literal, true},
		{"single quoted literal", "export API_KEY='" + literal + "'", literal, false},
		{"not a variable name", "TOKEN=opaque!$123", "opaque!$123", false},
		{"explicit placeholder", "TOKEN=${FAKE}", "${FAKE}", true},
		{"explicit handle substring", "⟦KEY:github_pat_1234T⟧", "github_pat_1234T", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var opts detect.Options
			if tc.registered {
				opts.Registered = []detect.Registered{{Type: detect.Key, Normalized: tc.value}}
			}
			got := detect.Detect(tc.text, opts)
			require.Len(t, got, 1)
			require.Equal(t, detect.Key, got[0].Type)
			require.Equal(t, tc.registered, got[0].Registered)
			require.Equal(t, tc.value, tc.text[got[0].Start:got[0].End])
		})
	}
}

func TestAdjacentReferenceDoesNotBecomeKey(t *testing.T) {
	t.Parallel()
	key := "ghp_" + strings.Repeat("Zq4K2t", 6)
	for _, ref := range []string{"$github_pat_token", "${github_pat_token}", "%github_pat_token%"} {
		t.Run(ref, func(t *testing.T) {
			text := "export TOKEN=prefix" + ref + "\nTOKEN=\"" + key + ref + "\""
			got := detect.Detect(text, detect.Options{})
			require.Len(t, got, 1)
			require.Equal(t, key, text[got[0].Start:got[0].End])
			require.Equal(t, "github", got[0].Provider)
		})
	}
}

func TestPercentExpansionRequiresUnquotedWindowsContext(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		file, text, literal string
	}{
		{"settings.cmd", "TOKEN=abc%region%def", ""},
		{"settings.BAT", "TOKEN=%region%", ""},
		{"settings.cmd", `TOKEN="abc%region%def"`, "abc%region%def"},
		{"settings.cmd", `TOKEN='%region%'`, "%region%"},
		{"settings.sh", "export TOKEN=%region%", "%region%"},
		{".env", "TOKEN=abc%region%def", "abc%region%def"},
	} {
		t.Run(tc.file+"/"+tc.text, func(t *testing.T) {
			got := detect.Detect(tc.text, detect.Options{Filename: tc.file})
			if tc.literal == "" {
				require.Empty(t, got)
				return
			}
			require.Len(t, got, 1)
			require.Equal(t, detect.Key, got[0].Type)
			require.Equal(t, tc.literal, tc.text[got[0].Start:got[0].End])
		})
	}
}
