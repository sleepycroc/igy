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
	input := []string{`{"note":"AB33"}`, "--password AB33"}
	got, err := f.e.MaskBatch(ctx, "", engine.UserInput, input)
	require.NoError(t, err)
	h, err := f.v.Lookup(ctx, token.PW, "AB33")
	require.NoError(t, err)
	for i, text := range input {
		require.Equal(t, strings.Replace(text, "AB33", h, 1), got[i].Text)
	}
}
