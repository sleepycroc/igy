package cli_test

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExplicitSpellingRejectsEscapeRuns(t *testing.T) {
	initialize(t)
	for _, value := range []string{"003c", "u2028", "x03c", "a.b-c1", "&#60;", "&amp;", "007F", "x3c", "%3C", "2E"} {
		t.Run(value, func(t *testing.T) {
			success(t, `"`+value+`"`, "add", "--type", "KEY")
			out := execute(t, value, "add", "--type", "KEY")
			require.Error(t, out.err)
			require.Contains(t, out.diagnostic, "[igy]")
			require.Empty(t, out.out)
		})
	}
}

func TestAutomaticSpellingNeverClaimed(t *testing.T) {
	for _, action := range []string{"hook", "ignore"} {
		t.Run(action, func(t *testing.T) {
			initialize(t)
			h := success(t, "FAKEu003c@EXAMPLE.INVALID", "add", "--type", "EMAIL")
			const alias = "FakeU003C@Example.Invalid"
			if action == "hook" {
				input := `{"sessionId":"test","event":{"type":"input","text":"hi ` + alias + ` now"}}`
				require.Contains(t, success(t, input, "hook", "omo", "input"), h)
			} else {
				success(t, alias, "ignore")
			}
			// A new NAME can own these bytes only if neither path reserved them.
			require.NotEqual(t, h, success(t, alias, "add", "--type", "NAME"))
		})
	}
}
