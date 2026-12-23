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

func TestFreshEncodedOriginal(t *testing.T) {
	for _, spelling := range []string{`USER\u0040example.org`, `USER%40example.org`} {
		for _, reverse := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/reverse=%t", spelling, reverse), func(t *testing.T) {
				f := setup(t)
				const original = "USER@example.org"
				input := []string{`folder C:\src`, "use " + original, "prior " + spelling + "_backup"}
				if reverse {
					input[1], input[2] = input[2], input[1]
				}
				for range 2 {
					got, err := f.e.MaskBatch(t.Context(), "", engine.UserInput, input)
					require.NoError(t, err)
					h, err := f.v.Lookup(t.Context(), token.EMAIL, original)
					require.NoError(t, err)
					for i, line := range input {
						require.Equal(t, strings.NewReplacer(original, h, spelling, h).Replace(line), got[i].Text)
					}
				}
			})
		}
	}
}

func TestLiteralPathMatrix(t *testing.T) {
	for _, tc := range []struct {
		kind          token.Type
		prefix, value string
	}{
		{token.KEY, "API_KEY=", "foo_BarDemo12"},
		{token.KEY, "API_KEY=", "u0041_BarDemo12"},
		{token.PW, "DB_PASSWORD=", "bob_secret123"},
		{token.PW, "DB_PASSWORD=", "night_secret123"},
		{token.PW, "DB_PASSWORD=", "tab_secret123"},
		{token.EMAIL, "use ", "fake7@example.invalid"},
		{token.PHONE, "use ", "010-1234-5678"},
		{token.CARD, "use ", "4111-1111-1111-1111"},
		{token.RRN, "use ", "900101-1234567"},
	} {
		for _, sep := range []string{`\`, "/", ":"} {
			for _, affix := range []string{"%s_backup", "prefix%s_backup", "...prefix%s"} {
				for _, reverse := range []bool{false, true} {
					name := fmt.Sprintf("%s/%s/%q/%s/reverse=%t", tc.kind, tc.value, sep, affix, reverse)
					t.Run(name, func(t *testing.T) {
						path := `open C:\Users\x` + sep + fmt.Sprintf(affix, tc.value) + " now"
						use := tc.prefix + tc.value
						if reverse {
							use, path = path, use
						}
						checkLiteralPath(t, tc.kind, tc.value, use+"\n"+path)
					})
				}
			}
		}
	}
}

func checkLiteralPath(t *testing.T, kind token.Type, value, input string) {
	t.Helper()
	f := setup(t)
	for pass := range 2 {
		got, err := f.e.Mask(t.Context(), "", engine.UserInput, input)
		require.NoError(t, err)
		h, err := f.v.Lookup(t.Context(), kind, value)
		require.NoError(t, err)
		require.Equal(t, strings.ReplaceAll(input, value, h), got.Text, "pass %d", pass)
		restored, err := f.e.Restore(t.Context(), "", exitcheck.Command{}, got.Text)
		require.NoError(t, err)
		require.Nil(t, restored.Block)
		require.Equal(t, input, restored.Text)
	}
}
