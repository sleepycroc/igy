package engine_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
)

type occurrence struct {
	name, before, after string
	secret              bool
}

func TestNine(t *testing.T) {
	checkOccurrences(t, []occurrence{
		{"envChain", "export MODE='two words' PASSWORD='' API_KEY=", " # note", true},
		{"envProgram", "env API_KEY=", " client", true},
		{"envSpaced", "DB_PASSWORD = ", " # config\n", true},
		{"envSeparator", "printf ok; TOKEN=", " client", true},
		{"yamlDash", "accounts:\n  - api_key: # pending\n\n      \"", "\"\n    name: John\n", true},
		{"yamlFold", "accounts:\n  - password: >-\n      ", "\n", true},
		{"yamlSibling", "accounts:\n  - password:\n    email: ", "\n", true},
		{"jsonHeader", `{"headers":{"Authorization":"Bearer `, `"}}`, true},
		{"jsonScript", `{"script":"echo \ud83d\ude80\nclient --password\u0020`, `"}`, true},
		{"jsonArgv", `{"argv":["/bin/bash","-lc","MODE=dev API_KEY=`, ` client"]}`, true},
		{"jsonOpt", `{"argv":["client","--token", "\u0020`, `"]}`, true},
		{"shellScript", "sh -c 'client --password ", "'", true},
		{"flagQuote", `client "--password"=`, "", true},
		{"flagMix", "client --access-key='", "' --quiet", true},
		{"headerLong", "curl --header='Authorization: Bearer ", "' https://example.invalid", true},
		{"headerTab", "curl -H \"Authorization:\tBearer  ", "\" https://example.invalid", true},
		{"headerLine", "Authorization: bearer\t", "\n", true},
		{"ordinaryCopy", `TOKEN="x y" cp -p `, " backup", true},
		{"ordinaryStop", "TOKEN=ok client -- --password ", "", true},
		{"ordinaryNote", `{"note":"client --password `, `"}`, true},
	})
}

func TestControl9(t *testing.T) {
	checkOccurrences(t, []occurrence{
		{"envTight", "DB_PASSWORD =", "\n", true},
		{"envTrailing", "API_KEY = ", " # config\n", true},
		{"ordinaryRef", "TOKEN=$TOKEN cp -p ", " backup", true},
		{"ordinaryRefStop", "TOKEN=$TOKEN client -- --password ", "", true},
	})
}

func TestAtomic9(t *testing.T) {
	for name, prefix := range map[string]string{
		"envProgram":  "env API_KEY=xxx client",
		"envSpaced":   "DB_PASSWORD = xxx # config\n",
		"jsonHeader":  `{"headers":{"Authorization":"Bearer xxx"}}`,
		"shellScript": `sh -c 'client --password xxx'`,
		"flagQuote":   `client "--password"=xxx`,
		"headerLong":  "curl --header='Authorization: Bearer xxx' https://example.invalid",
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			ctx := t.Context()
			h, err := f.e.Mask(ctx, "", engine.ToolOutput, "agent@example.invalid")
			require.NoError(t, err)
			wire := prefix + "\nclient --user " + h.Text
			r, err := f.e.Restore(ctx, "", exitcheck.Command{}, wire)
			require.NoError(t, err)
			require.Empty(t, r.Text)
			require.NotNil(t, r.Block)
			require.Equal(t, exitcheck.Placeholder, r.Block.Reason)
			require.Equal(t, "xxx", wire[r.Block.Start:r.Block.End])
			require.Len(t, r.Notices, 1)
			require.Contains(t, r.Notices[0], "blocked")
			list, err := f.v.List(ctx)
			require.NoError(t, err)
			require.True(t, list[0].LastAIOutput.IsZero())
		})
	}
}

func checkOccurrences(t *testing.T, cases []occurrence) {
	t.Helper()
	const address = "agent@example.invalid"
	for _, tc := range cases {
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
				result, restoreErr := f.e.Restore(ctx, "", dst, wire)
				require.NoError(t, restoreErr)
				if tc.secret {
					require.Empty(t, result.Text)
					require.NotNil(t, result.Block)
					require.Equal(t, exitcheck.Denied, result.Block.Reason)
					require.Equal(t, len(tc.before), result.Block.Start)
					require.Equal(t, h.Text, wire[result.Block.Start:result.Block.End])
				} else {
					require.Nil(t, result.Block)
					require.Equal(t, raw, result.Text)
				}
			}
			list, err := f.v.List(ctx)
			require.NoError(t, err)
			require.Equal(t, tc.secret, list[0].LastAIOutput.IsZero())
			require.NoError(t, f.v.Ignore(ctx, token.EMAIL, address))
			m, err := f.e.Mask(ctx, "", engine.ModelBound, raw)
			require.NoError(t, err)
			// A raw address in a URL supplies an @ that its wire handle
			// and the filler do not. The raw operation alone is flagged.
			if tc.secret || tc.name == "ordinaryPort" {
				require.NotContains(t, m.Text, address)
				require.NotContains(t, m.Text, "TOKEN=ok ")
				tc.checkNotices(t, f, m)
			} else {
				require.Equal(t, raw, m.Text)
				require.Empty(t, m.Notices)
			}
			for _, input := range []string{wire, m.Text} {
				r, restoreErr := f.e.Restore(ctx, "", exitcheck.Command{}, input)
				require.NoError(t, restoreErr)
				require.Nil(t, r.Block)
				require.Equal(t, raw, r.Text)
			}
			literal := tc.before + "xxx" + tc.after
			x, err := f.e.Restore(ctx, "", exitcheck.Command{}, literal)
			require.NoError(t, err)
			if tc.secret {
				require.Empty(t, x.Text)
				require.NotNil(t, x.Block)
				require.Equal(t, exitcheck.Placeholder, x.Block.Reason)
				require.Equal(t, len(tc.before), x.Block.Start)
				require.Equal(t, "xxx", literal[x.Block.Start:x.Block.End])
			} else {
				require.Nil(t, x.Block)
				require.Equal(t, literal, x.Text)
			}
		})
	}
}

func (tc occurrence) checkNotices(t *testing.T, f *fixture, m engine.Result) {
	t.Helper()
	var extra string
	switch tc.name {
	case "ordinaryStop":
		key, err := f.v.Lookup(t.Context(), token.KEY, "ok")
		require.NoError(t, err)
		require.Contains(t, m.Text, "TOKEN="+key+" client -- --password ")
		require.Len(t, m.Notices, 2)
		return
	case "beforeFlag", "beforeLine", "afterLine", "flowLines":
		extra = "saved"
	case "roleSibling":
		extra = "demo"
	default:
		if strings.HasPrefix(tc.before, `TOKEN="x y"`) {
			require.NotContains(t, m.Text, "x y")
			require.Len(t, m.Notices, 2)
			return
		}
		require.Len(t, m.Notices, 1)
		return
	}
	password, err := f.v.Lookup(t.Context(), token.PW, extra)
	require.NoError(t, err)
	require.Contains(t, m.Text, password)
	require.NotContains(t, m.Text, extra)
	require.Len(t, m.Notices, 2)
}
