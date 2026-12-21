package engine_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/exitcheck"
)

func TestTen(t *testing.T) {
	checkOccurrences(t, []occurrence{
		{"envPath", "/usr/bin/env MODE=dev DB_PASSWORD=", " client", true},
		{"envClean", "env -i API_KEY=", " client", true},
		{"envQuoted", "env 'API_KEY=", "' client", true},
		{"envArray", `{"argv":["env","API_KEY=`, `","client"]}`, true},
		{"dotenv", "export DB_PASSWORD \t=\"", "\"  # note\r\n", true},
		{"shellOpts", "sh -ec 'client --password ", "'", true},
		{"shellSeparate", "sh -e -c 'client --password ", "'", true},
		{"shellArray", `["sh","-e","-c","client --password `, `"]`, true},
		{"script", `{"command":"sh -c 'client --token=`, `'"}`, true},
		{"headerShort", "curl -H'Authorization: Bearer ", "' https://example.invalid", true},
		{"headerLong", `curl --header="authorization: bearer `, `" https://example.invalid`, true},
		{"jsonHeader", `{"headers":{"AUTHORIZATION":"Bearer\t`, `"}}`, true},
		{"flags", `client '--password'="`, `"`, true},
		{"continuation", "client --password \\\n  ", "", true},
		{"yamlFlow", `{user: dev, password: "`, "\"}\n", true},
		{"yamlSeq", "items:\n  - password: |\n      ", "\n", true},
		{"ordinary", "MODE=test cp -p ", " dest", false},
		{"ordinaryProse", "Reset the password for ", ".", false},
		{"ordinaryScript", "sh -c 'TOKEN=$TOKEN mkdir -p ", "'", false},
	})
}

func TestTenAtomic(t *testing.T) {
	for _, tc := range []struct {
		dst        exitcheck.Destination
		name, form string
	}{
		{exitcheck.Command{}, "envArray", `{"argv":["env","API_KEY=xxx","client","--user","@"]}`},
		{exitcheck.Command{}, "shellOpts", "sh -ec 'client --password xxx --user @'"},
		{exitcheck.Command{}, "shellArray", `["sh","-e","-c","client --password xxx --user @"]`},
		{exitcheck.Command{}, "continuation", "client --password \\\n  xxx --user @"},
		{exitcheck.File("settings.yaml"), "yamlFlow", "{user: \"@\", password: \"xxx\"}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t)
			ctx := t.Context()
			h, err := f.e.Mask(ctx, "", engine.ToolOutput, "agent@example.invalid")
			require.NoError(t, err)
			wire := strings.Replace(tc.form, "@", h.Text, 1)
			r, err := f.e.Restore(ctx, "", tc.dst, wire)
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

func TestOperationPolicy(t *testing.T) {
	checkOccurrences(t, []occurrence{
		{"beforeFlag", "client --user ", " --password saved", true},
		{"afterFlag", "client --secret saved --user ", "", true},
		{"beforeLine", "contact: ", "\npassword: saved", true},
		{"afterLine", "password: saved\ncontact: ", "", true},
		{"toolSet", `{"headers":{"Authorization":"Bearer saved"},"to":"`, `"}`, true},
		{"arraySibling", `{"to":"`, `","cmd":["client","--token","saved"]}`, true},
		{"ordinaryPrefix", "TOKEN=$TOKEN client --user ", " --token saved", false},
		{"ordinaryHeader", "curl -H 'Accept: text/plain' --user ", "", false},
		{"prefixScript", "MODE=test sh -ec 'client --password ", "'", true},
		{"prefixHeader", "MODE=test curl -H'Authorization: Bearer ", "'", true},
		{"prefixEnv", "MODE=test env -i API_KEY=", " client", true},
		{"prefixEnvQuoted", "MODE=test env 'API_KEY=", "' client", true},
		{"authAttached", "curl -HAuthorization:Basic --user ", "", true},
		{"flowLines", "{user: \"", "\",\n password: saved}\n", true},
	})
}

func TestOperationAnnotation(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	h, err := f.e.Mask(ctx, "", engine.ToolOutput, "agent@example.invalid")
	require.NoError(t, err)
	notes, err := f.e.Annotate(ctx, "", "client --user "+h.Text+" --api-key saved")
	require.NoError(t, err)
	require.Len(t, notes, 1)
	require.Contains(t, notes[0], "= key")
}
