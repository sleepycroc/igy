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
		"client --token ${YOUR_API_KEY}",
		"client -p 'xxx' --user ⟦EMAIL:a4c2T⟧",
	} {
		t.Run(text, func(t *testing.T) {
			got, b := c.Check(t.Context(), exitcheck.Command{}, text)
			require.Nil(t, b)
			require.Equal(t, strings.ReplaceAll(text, token.Format(email), "fake@example.invalid"), got.Text)
		})
	}
	for _, text := range []string{
		"echo password xxx", "echo api_key xxx",
		"client --pw xxx", "client --pw=xxx", "client --cache-token=xxx", "client --api_key xxx",
	} {
		t.Run(text, func(t *testing.T) {
			got, b := c.Check(t.Context(), exitcheck.Command{}, text)
			require.Zero(t, got)
			require.NotNil(t, b)
			require.Equal(t, exitcheck.Placeholder, b.Reason)
			require.Equal(t, "xxx", text[b.Start:b.End])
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

func TestCredentialPositionRestrictsOnlyTheRelevantOccurrence(t *testing.T) {
	t.Parallel()
	email := handle(t, token.EMAIL, "")
	c := exitcheck.Checker{Resolver: vault{email: exitcheck.Value("fake@example.invalid")}}
	h := token.Format(email)
	dst := exitcheck.ExternalSend("mail")
	control := "client --user " + h + " --cache-token=" + h
	plain, block := c.Check(t.Context(), exitcheck.Command{}, control)
	require.Nil(t, block)
	require.Equal(t, "client --user fake@example.invalid --cache-token=fake@example.invalid", plain.Text)
	denied, block := c.Check(t.Context(), dst, control)
	require.Zero(t, denied)
	require.NotNil(t, block)
	require.Equal(t, exitcheck.Denied, block.Reason)

	input := control + ` --password "` + h + `" --user ` + h + "\nAuthorization: Bearer " + h
	result, blocks := c.CheckAll(t.Context(), dst, input)
	require.Zero(t, result)
	require.Len(t, blocks, 3)
	for i, start := range []int{len(control) - len(h), len(control + ` --password "`), len(input) - len(h)} {
		require.Equal(t, exitcheck.Denied, blocks[i].Reason)
		require.Equal(t, start, blocks[i].Start)
		require.Equal(t, h, input[start:blocks[i].End])
	}
}

func TestCredentialPositionsAfterEmptyFields(t *testing.T) {
	t.Parallel()
	email := handle(t, token.EMAIL, "")
	c := exitcheck.Checker{Resolver: vault{email: exitcheck.Value("agent@example.invalid")}}
	for _, tc := range []struct {
		prefix string
		kind   token.Type
	}{
		{"PASSWORD=\nAPI_KEY=", token.KEY},
		{"API_KEY=\nPASSWORD=", token.PW},
		{"token:\n  password: ", token.PW},
		{"secret:\n  api_key: ", token.KEY},
		{"token:\n  --password ", token.PW},
		{"secret: Bearer ", token.KEY},
		{"앞 PASSWORD=  \r\nTOKEN=\r\n\tAPI_KEY=", token.KEY},
		{"{\"password\":\n  \"", token.PW},
	} {
		t.Run(tc.prefix, func(t *testing.T) {
			text := tc.prefix + token.Format(email)
			_, placeholder := c.Check(t.Context(), exitcheck.Command{}, tc.prefix+"xxx")
			require.NotNil(t, placeholder)
			require.Equal(t, exitcheck.Placeholder, placeholder.Reason)
			require.Equal(t, len(tc.prefix), placeholder.Start)
			require.Equal(t, tc.kind, exitcheck.CredentialPositions(text)[placeholder.Start])
			r, b := c.Check(t.Context(), exitcheck.ExternalSend("mail"), text)
			require.Zero(t, r)
			require.NotNil(t, b)
			require.Equal(t, exitcheck.Denied, b.Reason)
			require.Equal(t, placeholder.Start, b.Start)
		})
	}
	for _, prefix := range []string{"PASSWORD=\n", "API_KEY= \r\n  ", "secret:\n"} {
		text := prefix + token.Format(email)
		r, b := c.Check(t.Context(), exitcheck.ExternalSend("mail"), text)
		require.Zero(t, r)
		require.NotNil(t, b)
		require.Equal(t, exitcheck.Denied, b.Reason)
		require.Equal(t, len(prefix), b.Start)
		r, b = c.Check(t.Context(), exitcheck.Command{}, text)
		require.Nil(t, b)
		require.Equal(t, prefix+"agent@example.invalid", r.Text)
	}
}
