package engine_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
)

func TestGateEight(t *testing.T) {
	const address = "agent@example.invalid"
	for _, tc := range []struct {
		name, before, after string
		secret              bool
	}{
		{"envQuoted", "export DB_PASSWORD=\"", "\" # use locally\n", true},
		{"envPair", "PASSWORD=\"\" API_KEY=", " client", true},
		{"yamlSequence", "accounts:\n  - password:\n      ", "\n", true},
		{"yamlFlow", "account: {user: demo, password: \"", "\"}\n", true},
		{"yamlComments", "account:\r\n  password: # note\r\n  # pending\r\n\r\n    ", "\r\n", true},
		{"yamlBlock", "api_key: |-\n   ", "\n", true},
		{"jsonCommand", "{\"cmd\":\"API_KEY=", " client\"}", true},
		{"jsonArray", "{\"argv\":[\"cli\",\"--secret\", \"\\t", " \"]}", true},
		{"jsonFields", "[{\"token\":null},{\"api_key\": \"", "\"}]", true},
		{"flagTabs", "client '--password'\t  '\t", " '", true},
		{"flagSpaces", "cli --access-key   \"  ", " \"", true},
		{"flagInline", "cli --passwd=", " --quiet", true},
		{"headerQuoted", "curl -H 'Authorization: Bearer   ", "' https://example.invalid", true},
		{"headerTab", "Authorization:\tBearer\t", "\r\n", true},
		{"prose", "Reset the password for ", ".", false},
		{"ordinaryCmd", "mkdir -p\t", "", false},
		{"ordinaryArgv", "[\"cp\",\"-p\",\"", "\",\"backup\"]", false},
		{"ordinaryEnv", "TOKEN=$TOKEN mkdir -p ", "", false},
		{"ordinaryUser", "client --user ", " --cache-token=local", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t)
			ctx := t.Context()
			h, err := f.e.Mask(ctx, "", engine.ToolOutput, address)
			require.NoError(t, err)
			id, err := token.Parse(h.Text)
			require.NoError(t, err)
			require.Equal(t, token.EMAIL, id.Type())
			raw, wire := tc.before+address+tc.after, tc.before+h.Text+tc.after
			for _, dst := range []exitcheck.Destination{exitcheck.ExternalSend("mail"), exitcheck.File("code.go"), exitcheck.File(".env.example")} {
				r, restoreErr := f.e.Restore(ctx, "", dst, wire)
				require.NoError(t, restoreErr)
				if tc.secret {
					require.Empty(t, r.Text)
					require.NotNil(t, r.Block)
					require.Equal(t, exitcheck.Denied, r.Block.Reason)
				} else {
					require.Nil(t, r.Block)
					require.Equal(t, raw, r.Text)
				}
			}
			list, err := f.v.List(ctx)
			require.NoError(t, err)
			require.Equal(t, tc.secret, list[0].LastAIOutput.IsZero())
			require.NoError(t, f.v.Ignore(ctx, token.EMAIL, address))
			m, err := f.e.Mask(ctx, "", engine.ModelBound, raw)
			require.NoError(t, err)
			literal := tc.before + "xxx" + tc.after
			x, err := f.e.Restore(ctx, "", exitcheck.Command{}, literal)
			require.NoError(t, err)
			if tc.secret {
				require.Equal(t, wire, m.Text)
				require.Len(t, m.Notices, 1)
				require.Empty(t, x.Text)
				require.NotNil(t, x.Block)
				require.Equal(t, exitcheck.Placeholder, x.Block.Reason)
			} else {
				require.Equal(t, raw, m.Text)
				require.Empty(t, m.Notices)
				require.Nil(t, x.Block)
				require.Equal(t, literal, x.Text)
			}
			r, err := f.e.Restore(ctx, "", exitcheck.Command{}, wire)
			require.NoError(t, err)
			require.Nil(t, r.Block)
			require.Equal(t, raw, r.Text)
		})
	}
}

func TestAtomic8(t *testing.T) {
	for name, text := range map[string]string{
		"envPair":     `PASSWORD="" API_KEY=xxx client --user @`,
		"jsonCommand": `{"cmd":"API_KEY=xxx client --user @"}`,
		"jsonArray":   `{"cmd":["sh","-c","API_KEY=xxx client --user @"]}`,
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			ctx := t.Context()
			h, err := f.e.Mask(ctx, "", engine.ToolOutput, "agent@example.invalid")
			require.NoError(t, err)
			wire := strings.Replace(text, "@", h.Text, 1)
			r, err := f.e.Restore(ctx, "", exitcheck.Command{}, wire)
			require.NoError(t, err)
			require.Empty(t, r.Text)
			require.NotNil(t, r.Block)
			require.Equal(t, exitcheck.Placeholder, r.Block.Reason)
			require.Equal(t, "xxx", wire[r.Block.Start:r.Block.End])
			list, err := f.v.List(ctx)
			require.NoError(t, err)
			require.True(t, list[0].LastAIOutput.IsZero())
		})
	}
}
