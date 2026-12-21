package exitcheck_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
)

func TestCredentialPositionsBlockWholeCommand(t *testing.T) {
	t.Parallel()
	email, err := token.Parse("⟦EMAIL:a4c2T⟧")
	require.NoError(t, err)
	key := handle(t, token.KEY, "openai")
	pw := handle(t, token.PW, "")
	c := exitcheck.Checker{Resolver: vault{
		email: exitcheck.Value("fake@example.invalid"), key: exitcheck.Value("fake-key"), pw: exitcheck.Value("fake-pw"),
	}}
	for _, tc := range []struct {
		text string
		want token.Token
	}{
		{"client --password xxx --user ⟦EMAIL:a4c2T⟧", pw},
		{"client --password=xxx", pw},
		{"client --passwd 'xxx'", pw},
		{"client --passwd=xxx", pw},
		{"client --api-key xxx --user ⟦EMAIL:a4c2T⟧", key},
		{"client --api-key=xxx", key},
		{"client --apikey xxx", key},
		{"client --apikey=xxx", key},
		{"client --user ⟦EMAIL:a4c2T⟧ --token xxx", key},
		{"client --token=xxx", key},
		{"client --secret xxx", key},
		{"client --secret=xxx", key},
		{"client --client-secret xxx", key},
		{"client --client-secret=xxx", key},
		{"client --access-key xxx", key},
		{"client --access-key=xxx", key},
		{"{\"api_key\":\n  \"xxx\",\"user\":\"⟦EMAIL:a4c2T⟧\"}", key},
		{"DB_PASSWORD_PROD=xxx", pw},
		{"DB_PASSWD_TEST=xxx", pw},
		{"PW_TEST=xxx", pw},
		{"echo $YOUR_API_KEY; client --password xxx", pw},
	} {
		t.Run(tc.text, func(t *testing.T) {
			got, b := c.Check(t.Context(), exitcheck.Command{}, tc.text)
			require.Zero(t, got)
			require.NotNil(t, b)
			require.Equal(t, exitcheck.Placeholder, b.Reason)
			require.Equal(t, []token.Token{tc.want}, b.Candidates)
			require.Equal(t, strings.Index(tc.text, "xxx"), b.Start)
			require.Equal(t, "xxx", tc.text[b.Start:b.End])
		})
	}
}

func TestOrdinaryArgumentsAndReferencesRemainLiteral(t *testing.T) {
	t.Parallel()
	email, err := token.Parse("⟦EMAIL:a4c2T⟧")
	require.NoError(t, err)
	c := exitcheck.Checker{Resolver: vault{email: exitcheck.Value("fake@example.invalid")}}
	for _, text := range []string{
		"echo ⟦EMAIL:a4c2T⟧ xxx", "echo xxx ⟦EMAIL:a4c2T⟧", "xxx ⟦EMAIL:a4c2T⟧",
		"echo ${YOUR_API_KEY}", "echo $YOUR_API_KEY", "API_KEY=$YOUR_API_KEY",
		"echo password xxx", "echo api_key xxx", "client --token ${YOUR_API_KEY}",
		"client -p 'xxx' --user ⟦EMAIL:a4c2T⟧",
		"client --pw xxx", "client --pw=xxx", "client --cache-token=xxx", "client --api_key xxx",
	} {
		t.Run(text, func(t *testing.T) {
			got, b := c.Check(t.Context(), exitcheck.Command{}, text)
			require.Nil(t, b)
			require.Equal(t, strings.ReplaceAll(text, token.Format(email), "fake@example.invalid"), got.Text)
		})
	}
}

func TestShortOptionsDoNotImplyPasswords(t *testing.T) {
	t.Parallel()
	pw := handle(t, token.PW, "")
	c := exitcheck.Checker{Resolver: vault{pw: exitcheck.Value("fake-pw")}}
	for _, text := range []string{
		"mkdir -p xxx", "echo -p xxx", "cp -p placeholder backup", `git commit -m "support -p xxx"`,
	} {
		t.Run(text, func(t *testing.T) {
			got, b := c.Check(t.Context(), exitcheck.Command{}, text)
			require.Nil(t, b)
			require.Equal(t, exitcheck.Result{Text: text}, got)
		})
	}
}
