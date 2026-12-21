package engine_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
)

func TestFivePositions(t *testing.T) {
	checkEmptyFields(t, true)
}

func TestFiveNoIgnore(t *testing.T) {
	checkEmptyFields(t, false)
}

func checkEmptyFields(t *testing.T, ignore bool) {
	t.Helper()
	const value = "agent@example.invalid"
	for _, prefix := range []string{
		"PASSWORD=\nAPI_KEY=", "API_KEY=\nPASSWORD=", "token:\n  password: ",
		"secret:\n  api_key: ", "token:\n  --password ", "secret: Bearer ",
		"PASSWORD= \r\nAPI_KEY=\r\nPASSWORD=", "Authorization: Bearer ", "--password ", "PASSWORD=",
	} {
		t.Run(prefix, func(t *testing.T) {
			f := setup(t)
			ctx := t.Context()
			h, err := f.e.Mask(ctx, "", engine.ToolOutput, value)
			require.NoError(t, err)
			if ignore {
				require.NoError(t, f.v.Ignore(ctx, token.EMAIL, value))
			}
			// Check the old personal handle before masking can reserve a secret alias.
			t.Run("restore", func(t *testing.T) {
				requireCredentialPolicy(t, f.e, prefix+h.Text)
			})
			list, err := f.v.List(ctx)
			require.NoError(t, err)
			require.Len(t, list, 1)
			assert.True(t, list[0].LastAIOutput.IsZero())
			m, err := f.e.Mask(ctx, "", engine.ModelBound, prefix+value)
			require.NoError(t, err)
			require.Equal(t, prefix+h.Text, m.Text)
			require.Len(t, m.Notices, 1)
			require.NotContains(t, m.Notices[0], value)
			r, err := f.e.Restore(ctx, "", exitcheck.Command{}, m.Text)
			require.NoError(t, err)
			require.Nil(t, r.Block)
			require.Equal(t, prefix+value, r.Text)
		})
	}
}
