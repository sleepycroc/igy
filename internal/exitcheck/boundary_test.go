package exitcheck_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
)

func TestFirstRefusalUsesSourceOrder(t *testing.T) {
	t.Parallel()
	c := exitcheck.Checker{Resolver: vault{}}
	const text = "앞 GITHUB_TOKEN=xxx [KEY:typo]"
	result, first := c.Check(t.Context(), exitcheck.Command{}, text)
	require.Zero(t, result)
	require.NotNil(t, first)
	require.Equal(t, exitcheck.Placeholder, first.Reason)
	require.Equal(t, "xxx", text[first.Start:first.End])

	input := text + " ⟦EMAIL:a4c2T⟧ YOUR_API_KEY [PW:typo] xxx"
	got, blocks := c.CheckAll(t.Context(), exitcheck.Command{}, input)
	require.Zero(t, got)
	require.Len(t, blocks, 6)
	require.Equal(t, *first, blocks[0])
	for i, want := range []string{"xxx", "[KEY:typo]", "⟦EMAIL:a4c2T⟧", "YOUR_API_KEY", "[PW:typo]", "xxx"} {
		require.Equal(t, want, input[blocks[i].Start:blocks[i].End])
	}
}

func TestInspectionCanTightenButNeverRelaxWirePolicy(t *testing.T) {
	t.Parallel()
	email := handle(t, token.EMAIL, "")
	key := handle(t, token.KEY, "")
	dst := exitcheck.ExternalSend("mail")
	policy := exitcheck.Policy{}
	c := exitcheck.Checker{
		Resolver: vault{email: exitcheck.Value("fake-nested"), key: exitcheck.Value("fake-direct")},
		Policy:   policy,
		Inspect: func(_ context.Context, value exitcheck.Value) *exitcheck.Block {
			if value == "fake-nested" {
				return policy.Check(dst, token.PW)
			}
			return nil
		},
	}
	text := "앞 " + token.Format(email) + " " + token.Format(key)
	result, blocks := c.CheckAll(t.Context(), dst, text)
	require.Zero(t, result)
	require.Len(t, blocks, 2)
	for i, want := range []token.Token{email, key} {
		b := blocks[i]
		require.Equal(t, exitcheck.Denied, b.Reason)
		require.Equal(t, want, b.Token)
		require.Equal(t, token.Format(want), text[b.Start:b.End])
	}
}

func TestBlockDiscardsEntireOperation(t *testing.T) {
	t.Parallel()
	email := handle(t, token.EMAIL, "")
	key := handle(t, token.KEY, "openai")
	missing := handle(t, token.PHONE, "")
	c := exitcheck.Checker{Resolver: vault{email: exitcheck.Value("fake@example.invalid"), key: exitcheck.Value("fake")}}
	for _, tc := range []struct {
		offender string
		reason   exitcheck.Reason
	}{
		{token.Format(missing), exitcheck.Missing},
		{token.Format(key), exitcheck.Denied},
		{"⟦bad⟧", exitcheck.NearMiss},
		{"YOUR_API_KEY", exitcheck.Placeholder},
		{"[KEY:...]", exitcheck.NearMiss},
	} {
		t.Run(string(tc.reason)+tc.offender, func(t *testing.T) {
			input := "앞 " + token.Format(email) + " " + tc.offender + " " + token.Format(email)
			got, b := c.Check(t.Context(), exitcheck.ExternalSend("mail"), input)
			require.Zero(t, got)
			require.NotNil(t, b)
			require.Equal(t, tc.reason, b.Reason)
			require.Equal(t, tc.offender, input[b.Start:b.End])
		})
	}
}

func TestPathExceptionsAreExactAndAbsolute(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "app.env")
	key := handle(t, token.KEY, "")
	for _, tc := range []struct {
		path       string
		exceptions []string
	}{
		{"main.go", nil},
		{path, nil},
		{filepath.Join(dir, "other.env"), []string{path}},
		{path + ".bak", []string{path}},
		{path, []string{dir}},
		{"app.env", []string{"app.env"}},
		{filepath.Join(dir, ".environment"), []string{path}},
		{filepath.Join(dir, ".env.test", "app.go"), []string{path}},
		{filepath.Join(dir, ".env") + "/../app.go", []string{path}},
	} {
		c := exitcheck.Checker{Resolver: vault{key: exitcheck.Value("fake")}, Policy: exitcheck.Policy{AllowedPaths: tc.exceptions}}
		got, b := c.Check(t.Context(), exitcheck.File(tc.path), token.Format(key))
		require.Zero(t, got, tc.path)
		require.NotNil(t, b)
		require.Equal(t, exitcheck.Denied, b.Reason)
	}
}

func TestResolverFailureBlocksValuesAndSuggestions(t *testing.T) {
	t.Parallel()
	h := handle(t, token.KEY, "")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	c := exitcheck.Checker{Resolver: vault{h: exitcheck.Value("fake")}}
	for _, input := range []string{token.Format(h), "⟦typo⟧", "Bearer xxx"} {
		got, b := c.Check(ctx, exitcheck.Command{}, input)
		require.Zero(t, got)
		require.NotNil(t, b)
		require.Equal(t, exitcheck.Unavailable, b.Reason)
		require.Empty(t, b.Candidates)
	}
}

func TestSplitTypoSuggestsWithoutRestoring(t *testing.T) {
	t.Parallel()
	key := handle(t, token.KEY, "openai_test")
	c := exitcheck.Checker{Resolver: vault{key: exitcheck.Value("fake-key")}}
	for _, typo := range []string{"⟦KEY:openai_te⟧t_7f3aQ⟧", "⟦KEY:openai_te⟦t_7f3aQ⟧", "⟦KEY:openai_te t_7f3aQ⟧"} {
		input := "API_KEY=" + typo + " next"
		got, b := c.Check(t.Context(), exitcheck.Command{}, input)
		require.Zero(t, got)
		require.NotNil(t, b)
		require.Equal(t, exitcheck.NearMiss, b.Reason)
		require.Equal(t, []token.Token{key}, b.Candidates)
		require.Equal(t, typo, input[b.Start:b.End])
	}
}

func FuzzDeniedValues(f *testing.F) {
	key := handle(f, token.KEY, "openai")
	pw := handle(f, token.PW, "")
	email := handle(f, token.EMAIL, "")
	const (
		keyValue = "\x00fake-key"
		pwValue  = "\x00fake-password"
	)
	c := exitcheck.Checker{Resolver: vault{
		key: exitcheck.Value(keyValue), pw: exitcheck.Value(pwValue), email: exitcheck.Value("fake@example.invalid"),
	}}
	f.Add("앞", token.Format(key), false)
	f.Add(token.Format(email), token.Format(pw), true)
	f.Add("⟦", token.Format(key)+token.Format(pw), true)
	f.Add("plain", token.Format(email), false)
	f.Fuzz(func(t *testing.T, prefix, body string, external bool) {
		dst := exitcheck.File("app.env")
		if external {
			dst = exitcheck.ExternalSend("slack")
		}
		// Only the resolver can introduce NUL. Also exercise intact handles
		// after arbitrary bytes even when mutation destroys a seed's spelling.
		input := strings.ReplaceAll(prefix+token.Format(email)+body, "\x00", "")
		for _, suffix := range []string{"", token.Format(key), token.Format(pw)} {
			result, block := c.Check(t.Context(), dst, input+suffix)
			require.NotContains(t, result.Text, keyValue)
			require.NotContains(t, result.Text, pwValue)
			if suffix != "" {
				require.NotNil(t, block)
			}
			if block != nil {
				require.Zero(t, result)
			}
		}
	})
}
