package cli_test

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAddRejectsUnsafeLaterSpelling(t *testing.T) {
	initialize(t)
	for _, alias := range []string{
		"abc", "54321", "true,", "42,", "false", "null!", "u003c", `part\u0041`,
		`"leading`, `trailing"`, `\slash`, `end\`, ":colon", "comma,", "[list]", "{object}",
	} {
		t.Run(alias, func(t *testing.T) {
			first := `"` + alias + `"`
			h := success(t, first, "add", "--type", "KEY")
			require.Equal(t, h, success(t, first, "add", "--type", "KEY"))
			result := execute(t, alias, "add", "--type", "KEY", "--label", "rejected")
			require.Error(t, result.err)
			require.Empty(t, result.out)
			require.Contains(t, result.diagnostic, "[igy]")
			require.Contains(t, result.diagnostic, "spelling")
			require.NotContains(t, success(t, "", "list"), "rejected")
		})
	}
}

func TestAddSpellingCannotSpanMembers(t *testing.T) {
	initialize(t)
	success(t, `ALPHA@EXAMPLE.INVALID","Z`, "add", "--type", "EMAIL")
	alias := `alpha@example.invalid","z`
	got := execute(t, alias, "add", "--type", "EMAIL")
	require.Error(t, got.err)
	require.Contains(t, got.diagnostic, "[igy]")
	require.NotContains(t, got.diagnostic, alias)
}

func TestAddSimpleSpellingKeepsOwner(t *testing.T) {
	initialize(t)
	for _, pair := range [][3]string{
		{"PHONE", "1-202-555-0175", "1.202.555.0175"},
		{"KEY", `"a.beta-c1"`, "a.beta-c1"},
		{"KEY", `"가나다라"`, "가나다라"},
	} {
		first := success(t, pair[1], "add", "--type", pair[0])
		require.Equal(t, first, success(t, pair[2], "add", "--type", pair[0]))
	}
}
