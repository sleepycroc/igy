package proxy_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

func TestExistingPasswordRestoresVerbatim(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	for _, value := range []string{`A\\B33`, `A\nB33`, `A\/B33`, `A\u004233`} {
		h, err := f.v.GetOrCreate(ctx, vault.Entry{Type: token.PW, Value: value})
		require.NoError(t, err)
		e, err := engine.New(f.cfg, f.v)
		require.NoError(t, err)
		got, err := e.Restore(ctx, "", exitcheck.Command{}, `{"msg":"`+h+`"}`)
		require.NoError(t, err)
		require.Nil(t, got.Block)
		require.Equal(t, `{"msg":"`+value+`"}`, got.Text)
	}
}

func TestRequestScalarOwnership(t *testing.T) {
	for _, tc := range []struct{ value, scalar string }{
		{"true", "true"},
		{"false", "false"},
		{"null", "null"},
		{"42", "420"},
		{"tru", "true"},
		{"als", "false"},
		{"ull", "null"},
		{"e3", "1e3"},
	} {
		field := fmt.Sprintf(`{"password":%q,"k":"API_KEY=Siskin726"}`, tc.value)
		number := fmt.Sprintf(`{"n":%s}`, tc.scalar)
		for _, input := range [][]string{{field, number}, {number, field}} {
			t.Run(strings.Join(input, "/"), func(t *testing.T) {
				f := setup(t)
				ctx := t.Context()
				e, err := engine.New(f.cfg, f.v)
				require.NoError(t, err)
				got, err := e.MaskBatch(ctx, "", engine.UserInput, input)
				require.NoError(t, err)
				entries, err := f.v.List(ctx)
				require.NoError(t, err)
				require.Len(t, entries, 3) // two fixture entries and the assignment
				key, err := f.v.Lookup(ctx, token.KEY, siblingKey)
				require.NoError(t, err)
				require.True(t, strings.HasPrefix(key, "⟦KEY:"))
				for i, text := range input {
					require.Equal(t, strings.ReplaceAll(text, siblingKey, key), got[i].Text)
				}
			})
		}
	}
}
