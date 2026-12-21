package engine_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
)

func TestEleven(t *testing.T) {
	const address = "agent@example.invalid"
	for name, form := range map[string]string{
		"prefixBoth":   "API_KEY=@ mkdir -p @",
		"prefixFill":   "API_KEY=xxx mkdir -p @",
		"prefixOrd":    "TOKEN=$TOKEN mkdir -p @",
		"prefixOption": "MODE=local client --password @",
		"quotedHeader": "MODE=local curl '-HAuthorization: Bearer @'",
		"separateAuth": "MODE=local curl -H 'Authorization: token @'",
		"tokenHeader":  "MODE=local curl -H 'Authorization: Bearer @'",
		"jsonBody":     `MODE=local curl --json '{"password":"@"}'`,
		"formBody":     "MODE=local curl --data 'password=@'",
		"wrapped":      "MODE=local command sh -c 'client --password @'",
		"envChain":     "env MODE=local 'REGION=west' API_KEY=@ client",
		"envWrapper":   "MODE=local command env API_KEY=@ client",
		"jsonCommand":  `{"command":"MODE=local curl -H 'Authorization: token @'"}`,
		"jsonSibling":  `{"contact":"@","api\u005fkey":null}`,
		"flow":         `[{user: "@", password: saved}]`,
		"before":       "echo @ && client --secret saved",
		"after":        "client --token saved | echo @",
		"multi":        "client --password 'saved'\nuser=@",
		"envRedirect":  "MODE=local 2>/dev/null API_KEY=@ client",
		"oldFiller":    "DB_PASSWORD xxx\ncontact: @",
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			ctx := t.Context()
			h, err := f.e.Mask(ctx, "", engine.ToolOutput, address)
			require.NoError(t, err)
			id, err := token.Parse(h.Text)
			require.NoError(t, err)
			require.Equal(t, token.EMAIL, id.Type())
			wire := strings.ReplaceAll(form, "@", h.Text)
			raw := strings.ReplaceAll(form, "@", address)
			for _, dst := range []exitcheck.Destination{exitcheck.ExternalSend("mail"), exitcheck.File("code.go"), exitcheck.File(".env.example")} {
				r, restoreErr := f.e.Restore(ctx, "", dst, wire)
				require.NoError(t, restoreErr)
				require.Empty(t, r.Text)
				require.NotNil(t, r.Block)
			}
			mixed := wire
			if !strings.Contains(form, "xxx") {
				mixed = strings.Replace(form, "@", "xxx", 1) + "\ncontact: " + h.Text
			}
			assertAtomicEleven(t, f, mixed)
			require.NoError(t, f.v.Ignore(ctx, token.EMAIL, address))
			m, err := f.e.Mask(ctx, "", engine.ModelBound, raw)
			require.NoError(t, err)
			require.NotContains(t, m.Text, address)
			require.NotEmpty(t, m.Notices)
		})
	}
}

func TestElevenAtomic(t *testing.T) {
	for name, form := range map[string]string{
		"wrappedMixed": "MODE=local command sh -c 'client --password xxx --user @'",
		"oldFiller":    "DB_PASSWORD xxx\ncontact: @",
		"quotedMixed":  "MODE=local curl '-HAuthorization: Bearer xxx' --user @",
		"jsonMixed":    `{"command":"MODE=local curl -H 'Authorization: token xxx'","contact":"@"}`,
		"envMixed":     "env MODE=local 'REGION=west' API_KEY=xxx client --user @",
		"prefixMixed":  "API_KEY=xxx mkdir -p @",
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			h, err := f.e.Mask(t.Context(), "", engine.ToolOutput, "agent@example.invalid")
			require.NoError(t, err)
			assertAtomicEleven(t, f, strings.Replace(form, "@", h.Text, 1))
		})
	}
}

func assertAtomicEleven(t *testing.T, f *fixture, wire string) {
	t.Helper()
	ctx := t.Context()
	r, err := f.e.Restore(ctx, "", exitcheck.Command{}, wire)
	require.NoError(t, err)
	require.Empty(t, r.Text)
	require.NotNil(t, r.Block)
	require.Equal(t, exitcheck.Placeholder, r.Block.Reason)
	require.Equal(t, "xxx", wire[r.Block.Start:r.Block.End])
	list, err := f.v.List(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.True(t, list[0].LastAIOutput.IsZero())
}
