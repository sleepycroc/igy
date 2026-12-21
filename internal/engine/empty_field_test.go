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

type fieldLayout struct{ name, before, after string }

func TestSixFields(t *testing.T) {
	checkFields(t, []fieldLayout{
		{"yamlLF", "password:\n  ", "\n"},
		{"yamlCRLF", "api_key:\r\n  \"", "\"\r\n"},
		{"yamlNested", "account:\n  password:\n    '", "'\n"},
		{"yamlInline", "account:\n  password: '", "'\n"},
		{"yamlNext", "secret:\r\n  token:\r\n    api_key: ", "\r\n"},
		{"quotedYaml", "'password':\n  ", "\n"},
		{"json", `{"secret": {"password":"`, `"}}`},
		{"multiJSON", "{\"secret\":\r\n  {\"api_key\"\n   :\r\n    \"", "\"}}"},
		{"CRLF", "PASSWORD=\r\nSECRET=  \r\nAPI_KEY=", ""},
		{"flag", "token:\r\n  client --client-secret='", "'"},
		{"header", "PASSWORD=\r\nAuthorization: Bearer ", "\r\n"},
		{"shellQuoted", "client --password '\n  ", "'"},
	})
}

func TestSevenFields(t *testing.T) {
	checkFields(t, []fieldLayout{
		{"yamlBlank", "password:\n\n  ", "\n"},
		{"yamlWhitespace", "account:\r\n  api_key:\r\n    \r\n    \"", "\"\r\n"},
		{"yamlComment", "password: # personal account\n  ", "\n"},
		{"yamlNestedOpen", "account:\n  password:\n    '\n     ", "'\n"},
		{"yamlDeep", "parent:\n  child:\n    password:\n     ", "\n"},
		{"quotedBlank", "'password':\n\n  '", "'\n"},
		{"flagDouble", "cli --api-key=\"\r\n\t", "\""},
		{"flagMultiline", "cli --passwd '\n\n  ", "'"},
		{"jsonBlank", "{\"secret\" :\n\n  \"", "\"}"},
		{"multiEmpty", "PASSWORD=\r\n  SECRET=  \r\n  DB_PASSWD=", ""},
		{"yamlColonPadding", "api_key:  \r\n   ", "\r\n"},
		{"nestedBearer", "token:\n  Bearer\t", "\n"},
	})
}

func checkFields(t *testing.T, layouts []fieldLayout) {
	t.Helper()
	const value = "agent@example.invalid"
	for _, tc := range layouts {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t)
			ctx := t.Context()
			h, err := f.e.Mask(ctx, "", engine.ToolOutput, value)
			require.NoError(t, err)
			raw, wire := tc.before+value+tc.after, tc.before+h.Text+tc.after
			for _, dst := range []exitcheck.Destination{exitcheck.ExternalSend("mail"), exitcheck.File("code.go"), exitcheck.File(".env.example")} {
				r, restoreErr := f.e.Restore(ctx, "", dst, wire)
				require.NoError(t, restoreErr)
				assert.Empty(t, r.Text)
				if assert.NotNil(t, r.Block) {
					assert.Equal(t, exitcheck.Denied, r.Block.Reason)
				}
			}
			list, err := f.v.List(ctx)
			require.NoError(t, err)
			require.Len(t, list, 1)
			assert.True(t, list[0].LastAIOutput.IsZero())
			require.NoError(t, f.v.Ignore(ctx, token.EMAIL, value))
			m, err := f.e.Mask(ctx, "", engine.ModelBound, raw)
			require.NoError(t, err)
			assert.Equal(t, wire, m.Text)
			assert.Len(t, m.Notices, 1)
			filler, err := f.e.Restore(ctx, "", exitcheck.Command{}, tc.before+"xxx"+tc.after)
			require.NoError(t, err)
			require.NotNil(t, filler.Block)
			require.Equal(t, exitcheck.Placeholder, filler.Block.Reason)
			r, err := f.e.Restore(ctx, "", exitcheck.Command{}, wire)
			require.NoError(t, err)
			require.Nil(t, r.Block)
			require.Equal(t, raw, r.Text)
		})
	}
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
