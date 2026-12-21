package exitcheck_test

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
)

type vault map[token.Token]exitcheck.Resolution

func (v vault) Resolve(ctx context.Context, t token.Token) (exitcheck.Resolution, error) {
	if r, ok := v[t]; ok {
		return r, ctx.Err()
	}
	return exitcheck.Unknown{}, ctx.Err()
}

func (v vault) Candidates(ctx context.Context, kind token.Type, provider string) ([]token.Token, error) {
	var matches []token.Token
	for t, r := range v {
		_, live := r.(exitcheck.Value)
		if live && (kind == "" || kind == t.Type()) && (provider == "" || provider == t.Label()) {
			matches = append(matches, t)
		}
	}
	return matches, ctx.Err()
}

func handle(t testing.TB, kind token.Type, label string) token.Token {
	t.Helper()
	h, err := token.Generate(kind, label, bytes.NewReader([]byte{7, 15, 3, 10}))
	require.NoError(t, err)
	return h
}

func TestDestinationMatrix(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	allowed := filepath.Join(dir, "app.env")
	template := filepath.Join(dir, ".env.example")
	policy := exitcheck.Policy{AllowedPaths: []string{allowed, template}}
	for _, tc := range []struct {
		dst         exitcheck.Destination
		name        string
		credentials bool
	}{
		{exitcheck.Command{}, "execute", true},
		{exitcheck.File(".env"), "dotenv", true},
		{exitcheck.File(filepath.Join(dir, ".env.test")), "dotenv suffix", true},
		{exitcheck.File(".env.example"), "example", false},
		{exitcheck.File(".env.sample"), "sample", false},
		{exitcheck.File(".env.template"), "template", false},
		{exitcheck.File(".env.dist"), "dist", false},
		{exitcheck.File(".env.test.example"), "test example", false},
		{exitcheck.File(".env.prod.sample"), "prod sample", false},
		{exitcheck.File(".env.dev.local.template"), "local template", false},
		{exitcheck.File(".env.local.dist"), "local dist", false},
		{exitcheck.File(template), "explicitly allowed template", true},
		{exitcheck.File("app.go"), "source", false},
		{exitcheck.ExternalSend("slack"), "external", false},
		{exitcheck.File(allowed), "allowed", true},
	} {
		for _, kind := range []token.Type{token.KEY, token.PW, token.PHONE, token.EMAIL, token.RRN, token.NAME, token.CARD} {
			t.Run(tc.name+"/"+string(kind), func(t *testing.T) {
				h := handle(t, kind, "")
				c := exitcheck.Checker{Resolver: vault{h: exitcheck.Value(" fake ")}, Policy: policy}
				got, block := c.Check(t.Context(), tc.dst, "앞"+token.Format(h)+"!")
				if !tc.credentials && (kind == token.KEY || kind == token.PW) {
					require.Zero(t, got)
					require.NotNil(t, block)
					require.Equal(t, exitcheck.Denied, block.Reason)
					require.Equal(t, h, block.Token)
					require.NotEmpty(t, block.Guidance)
					return
				}
				require.Nil(t, block)
				require.Equal(t, exitcheck.Result{Text: "앞 fake !", Restored: []token.Token{h}}, got)
			})
		}
	}
}

func TestExitRows(t *testing.T) {
	t.Parallel()
	key := handle(t, token.KEY, "openai_test")
	wire := token.Format(key)
	deleted := handle(t, token.KEY, "old")
	unknown := handle(t, token.KEY, "missing")
	c := exitcheck.Checker{Resolver: vault{key: exitcheck.Value("fake"), deleted: exitcheck.Deleted{}}}
	for _, tc := range []struct {
		input  string
		output string
		reason exitcheck.Reason
		want   []token.Token
	}{
		{wire + "/" + wire, "fake/fake", "", nil},
		{"⟦KEY:openai_test_7f3aX⟧", "", exitcheck.NearMiss, []token.Token{key}},
		{"⟦KEY:openai_test_7f3a⟧", "", exitcheck.NearMiss, []token.Token{key}},
		{"⟦KEY:openai_test_7f3aQQ⟧", "", exitcheck.NearMiss, []token.Token{key}},
		{"⟦KEY:openai_test_f73aQ⟧", "", exitcheck.NearMiss, []token.Token{key}},
		{"⟦KEY:openai_test_7f3aQ", "", exitcheck.NearMiss, []token.Token{key}},
		{"⟦KY:openai_test_7f3aQ⟧", "", exitcheck.NearMiss, []token.Token{key}},
		{"⟦KEY:unrelated⟧", "", exitcheck.NearMiss, nil},
		{"Bearer [[KEY:openai_test_7f3aQ]]", "", exitcheck.NearMiss, []token.Token{key}},
		{"API_KEY=[KEY:openai_test_7f3aQ]", "", exitcheck.NearMiss, []token.Token{key}},
		{"Bearer [[KEY:openai_7f3aQ]]", "", exitcheck.NearMiss, nil},
		{"API_KEY=[KEY:...]", "", exitcheck.NearMiss, nil},
		{token.Format(unknown), "", exitcheck.Missing, nil},
		{token.Format(deleted), "", exitcheck.Tombstone, nil},
		{"Bearer xxx", "", exitcheck.Placeholder, []token.Token{key}},
	} {
		t.Run(tc.input, func(t *testing.T) {
			got, b := c.Check(t.Context(), exitcheck.Command{}, tc.input)
			require.Equal(t, tc.output, got.Text)
			if tc.reason == "" {
				require.Nil(t, b)
				require.Equal(t, []token.Token{key, key}, got.Restored)
				return
			}
			require.NotNil(t, b)
			require.Equal(t, tc.reason, b.Reason)
			require.NotEmpty(t, b.Guidance)
			require.ElementsMatch(t, tc.want, b.Candidates)
		})
	}
}

func TestAmbiguousTypoOffersBothWithoutChoosing(t *testing.T) {
	t.Parallel()
	first := handle(t, token.KEY, "openai")
	second, err := token.Generate(token.KEY, "openai", bytes.NewReader([]byte{7, 15, 3, 11}))
	require.NoError(t, err)
	c := exitcheck.Checker{Resolver: vault{first: exitcheck.Value("fake1"), second: exitcheck.Value("fake2")}}
	// ID of second, check of first.
	input := strings.Replace(token.Format(first), "7f3a", "7f3b", 1)
	got, b := c.Check(t.Context(), exitcheck.Command{}, input)
	require.Zero(t, got)
	require.NotNil(t, b)
	require.Equal(t, exitcheck.NearMiss, b.Reason)
	require.ElementsMatch(t, []token.Token{first, second}, b.Candidates)
}

func TestPlaceholderCandidates(t *testing.T) {
	t.Parallel()
	openai := handle(t, token.KEY, "openai")
	anthropic := handle(t, token.KEY, "anthropic")
	pw := handle(t, token.PW, "")
	c := exitcheck.Checker{Resolver: vault{
		openai: exitcheck.Value("fake1"), anthropic: exitcheck.Value("fake2"), pw: exitcheck.Value("fake3"),
	}}
	keys := []token.Token{openai, anthropic}
	for _, tc := range []struct {
		text string
		want []token.Token
	}{
		{"YOUR_API_KEY", keys},
		{"  password:\n  YOUR_API_KEY", keys},
		{"xxx", keys},
		{"<api_key>", keys},
		{"Authorization: Bearer xxx", keys},
		{"API_KEY= placeholder", keys},
		{"API_KEY=changeme", keys},
		{"password: 'xxx'", []token.Token{pw}},
		{"OPENAI_API_KEY_TEST=\"YOUR_API_KEY\"", []token.Token{openai}},
		{`{"anthropic_api_key":"<api_key>"}`, []token.Token{anthropic}},
		{"Bearer sk-...xxxx", []token.Token{openai}},
		{"sk-ant-xxxx", []token.Token{anthropic}},
		{"GITHUB_TOKEN=xxx", []token.Token{}},
		{"API_KEY=${OPENAI_API_KEY}", nil},
		{"API_KEY=", nil},
		{"see xxx in docs", nil},
	} {
		t.Run(tc.text, func(t *testing.T) {
			got, b := c.Check(t.Context(), exitcheck.Command{}, tc.text)
			if tc.want == nil {
				require.Nil(t, b)
				require.Equal(t, tc.text, got.Text)
				return
			}
			require.Zero(t, got)
			require.NotNil(t, b)
			require.Equal(t, exitcheck.Placeholder, b.Reason)
			require.ElementsMatch(t, tc.want, b.Candidates)
		})
	}
}
