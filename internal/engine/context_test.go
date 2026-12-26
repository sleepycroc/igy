package engine_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
)

func TestPasswordContextPersistsForBareReplay(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	first, err := f.e.Mask(ctx, "s", engine.UserInput, "--password hunter2")
	require.NoError(t, err)
	h, err := f.v.Lookup(ctx, token.PW, "hunter2")
	require.NoError(t, err)
	id, err := token.Parse(h)
	require.NoError(t, err)
	require.Equal(t, token.PW, id.Type())
	require.Equal(t, "--password "+h, first.Text)

	second, err := f.e.Mask(ctx, "s", engine.UserInput, "hunter2")
	require.NoError(t, err)
	require.Equal(t, h, second.Text)
	replay, err := f.e.Mask(ctx, "s", engine.UserInput, first.Text)
	require.NoError(t, err)
	require.Equal(t, first.Text, replay.Text)
}

func TestReview4Context(t *testing.T) {
	const value = "agent@example.invalid"
	for _, field := range []struct {
		before, after string
		kind          token.Type
	}{
		{"PASSWORD=", "", token.PW},
		{"API_KEY=", "", token.KEY},
		{`{"password": "`, `"}`, token.PW},
		{"api_key: '", "'", token.KEY},
		{"client --password ", "", token.PW},
		{"Authorization: Bearer ", "", token.KEY},
	} {
		for _, start := range []string{"fresh", "seen", "seenIgnored", "ignoredOnly"} {
			t.Run(field.before+start, func(t *testing.T) {
				f := setup(t)
				ctx := t.Context()
				input := field.before + value + field.after
				var old string
				if start == "seen" || start == "seenIgnored" {
					prior, err := f.e.Mask(ctx, "", engine.ToolOutput, value)
					require.NoError(t, err)
					old = prior.Text
					plain, err := f.e.Restore(ctx, "", exitcheck.ExternalSend("mail"), old)
					require.NoError(t, err)
					require.Equal(t, value, plain.Text)
				}
				if start == "seenIgnored" || start == "ignoredOnly" {
					require.NoError(t, f.v.Ignore(ctx, token.EMAIL, value))
				}
				ignored, err := f.v.Ignored(ctx, field.kind, value)
				require.NoError(t, err)
				require.False(t, ignored)
				m, err := f.e.Mask(ctx, "s", engine.UserInput, input)
				require.NoError(t, err)
				require.NotContains(t, m.Text, value)
				if old != "" {
					require.Equal(t, field.before+old+field.after, m.Text)
				}
				requireCredentialPolicy(t, f.e, m.Text)
				r, err := f.e.Restore(ctx, "s", exitcheck.Command{}, m.Text)
				require.NoError(t, err)
				require.Equal(t, input, r.Text)
				require.Len(t, m.Notices, 1)
				require.NotContains(t, m.Notices[0], value)
				info, err := f.e.Annotate(ctx, "s", m.Text)
				require.NoError(t, err)
				require.Len(t, info, 1)
				want := "password"
				if field.kind == token.KEY {
					want = "key"
				}
				require.Contains(t, m.Notices[0], want+" in input")
				require.Contains(t, info[0], "= "+want)
				require.NotContains(t, info[0], value)
			})
		}
	}
}

func requireCredentialPolicy(t *testing.T, e *engine.Engine, text string) {
	t.Helper()
	for _, dst := range []exitcheck.Destination{exitcheck.ExternalSend("mail"), exitcheck.File("code.go"), exitcheck.File(".env.example")} {
		r, err := e.Restore(t.Context(), "s", dst, text)
		require.NoError(t, err)
		require.Empty(t, r.Text)
		require.NotNil(t, r.Block)
		require.Equal(t, exitcheck.Denied, r.Block.Reason)
	}
}

func TestContextProtectsAlreadyTokenizedInput(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	m, err := f.e.Mask(ctx, "", engine.ToolOutput, "agent@example.invalid")
	require.NoError(t, err)
	for _, prefix := range []string{"PASSWORD=", "API_KEY=", `{"password":"`, "api_key: ", "--password ", "Authorization: Bearer "} {
		t.Run(prefix, func(t *testing.T) {
			requireCredentialPolicy(t, f.e, prefix+m.Text)
		})
	}
	list, err := f.v.List(ctx)
	require.NoError(t, err)
	require.True(t, list[0].LastAIOutput.IsZero())
}
