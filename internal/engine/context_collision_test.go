package engine_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
)

func TestContextCollisions(t *testing.T) {
	for _, pair := range [][2]string{
		{"--password change", "--password changeme"},
		{"--password PASS", "--password $PASSWORD"},
		{"--password DB", "--password ${DB_PASSWORD}"},
		{"--password your", "--password <your-password>"},
		{"--password must", "password: must be 8+ chars"},
		{"--password xyz", "Azxyz899"},
		{"--password AB33", `{"AB33":"note"}`},
		{"--password AB33", `{"note":"AB33"}`},
		{"--password bash", `{"tools":[{"function":{"name":"bash"}}]}`},
		{"--password Cedar97", `["Cedar97"]`},
		{"--password 'pw xxx'", "pw xxx"},
		{"--password 'pw changeme'", "pw changeme"},
		{"--password AB33", `{"A\u004233":"note"}`},
		{"--password AB33", `{"note":"A\u004233"}`},
		{"--password AB33", `{"note":"{\"k\":\"A\\u004233\"}"}`},
		{"--password AB33", "A%4233"},
		{"--password u0042", `{"note":"A\u004233"}`},
		{`--password 'A"B33'`, `{"note":"A\"B33"}`},
		{"--password A/B33", `{"note":"A\/B33"}`},
	} {
		for _, input := range [][]string{pair[:], {pair[1], pair[0]}} {
			t.Run(strings.Join(input, "/"), func(t *testing.T) {
				f := setup(t)
				got, err := f.e.MaskBatch(t.Context(), "", engine.UserInput, input)
				require.NoError(t, err)
				require.Len(t, got, len(input))
				for i, text := range input {
					require.Equal(t, text, got[i].Text)
				}
				list, err := f.v.List(t.Context())
				require.NoError(t, err)
				require.Empty(t, list)
			})
		}
	}
}

func TestCollisionKeepsIndependentKey(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	const doc = `{"password":"AB33","k":"API_KEY=Siskin726","note":"A\u004233"}`
	got, err := f.e.Mask(ctx, "", engine.UserInput, doc)
	require.NoError(t, err)
	h, err := f.v.Lookup(ctx, token.KEY, "Siskin726")
	require.NoError(t, err)
	restored, err := f.e.Restore(ctx, "", exitcheck.Command{}, got.Text)
	require.NoError(t, err)
	require.Nil(t, restored.Block)
	// Compare both wire spellings, not just the decoded JSON values.
	require.Equal(t, []string{strings.Replace(doc, "Siskin726", h, 1), doc}, []string{got.Text, restored.Text})
}

func TestWholeCopiesShareContext(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	input := []string{`{"password":"AB33"}`, "--password AB33", "AB33"}
	got, err := f.e.MaskBatch(ctx, "", engine.UserInput, input)
	require.NoError(t, err)
	h, err := f.v.Lookup(ctx, token.PW, "AB33")
	require.NoError(t, err)
	for i, text := range input {
		require.Equal(t, strings.Replace(text, "AB33", h, 1), got[i].Text)
	}
}

func TestContextProtectsLaterLiterals(t *testing.T) {
	for _, tc := range []struct{ first, later string }{
		{"--password must", "password: must be 8+ chars"},
		{"--password PASS", "--password $PASSWORD"},
		{"--password DB", "--password ${DB_PASSWORD}"},
		{"--password your", "--password <your-password>"},
		{"mysql --password=change -u user", "--password changeme"},
		{"mysql --password=an", "--password changeme"},
		{"Proxy-Authorization: Bearer change", "--password changeme"},
		{`password: "must be 8+ chars"`, "password: must be 8+ chars"},
		{"--password tru", `{"n":true}`},
		{"--password als", `{"n":false}`},
		{"--password ull", `{"n":null}`},
		{"--password ':true'", `{"n":true}`},
		{"--password '[42]'", `{"n":[42]}`},
		{"--password '[1,2]'", `{"n":[1,2]}`},
		{"--password ':1e5'", `{"n":1e5}`},
		{"--password 'false,'", `[false,1]`},
		{"--password 'null]'", `[null]`},
		{"--password 'pw xxx'", "pw xxx"},
		{"--password 'pw change'", "pw changeme"},
		{"--password ': xxx'", "password: xxx"},
		{"--password 'pw cha'", "pw changeme"},
		{"--password 'eme more'", "pw changeme more"},
	} {
		t.Run(tc.first, func(t *testing.T) {
			f := setup(t)
			ctx := t.Context()
			// Separate invocations: discovery cannot see the next input.
			first, err := f.e.Mask(ctx, "", engine.UserInput, tc.first)
			require.NoError(t, err)
			later, err := f.e.Mask(ctx, "", engine.UserInput, tc.later)
			require.NoError(t, err)
			require.Equal(t, []string{tc.first, tc.later}, []string{first.Text, later.Text})
			list, err := f.v.List(ctx)
			require.NoError(t, err)
			require.Empty(t, list)
		})
	}
}

func TestProtectedPhraseKeepsRefusal(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	_, err := f.e.Mask(ctx, "", engine.UserInput, "--password 'pw change'")
	require.NoError(t, err)
	next, err := f.e.Mask(ctx, "", engine.UserInput, "pw changeme")
	require.NoError(t, err)
	result, err := f.e.Restore(ctx, "", exitcheck.Command{}, next.Text)
	require.NoError(t, err)
	require.NotNil(t, result.Block)
	require.Equal(t, exitcheck.Placeholder, result.Block.Reason)
}
