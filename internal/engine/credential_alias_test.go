package engine_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

func TestReview4SameVault(t *testing.T) {
	for _, kind := range []token.Type{token.KEY, token.PW} {
		t.Run(string(kind), func(t *testing.T) {
			f := setup(t)
			ctx := t.Context()
			const value = "agent@example.invalid"
			field := "PASSWORD="
			if kind == token.KEY {
				field = "API_KEY="
			}
			old, err := f.e.Mask(ctx, "a", engine.ToolOutput, value)
			require.NoError(t, err)
			h, err := f.v.GetOrCreate(ctx, vault.Entry{Type: kind, Value: value})
			require.NoError(t, err)
			require.Equal(t, old.Text, h)
			m, err := f.e.Mask(ctx, "b", engine.ModelBound, field+value)
			require.NoError(t, err)
			require.Equal(t, field+h, m.Text)
			v2, err := (vault.Options{}).Open(ctx, f.cfg.Paths.VaultDB, master)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, v2.Close()) })
			second, err := engine.New(f.cfg, v2)
			require.NoError(t, err)
			for name, text := range map[string]string{"bare": h, "assignment": m.Text} {
				t.Run(name, func(t *testing.T) {
					requireCredentialPolicy(t, second, text)
				})
			}
			require.NoError(t, v2.Ignore(ctx, token.EMAIL, value))
			ignored, err := v2.Ignored(ctx, kind, value)
			require.NoError(t, err)
			require.False(t, ignored)
			m, err = second.Mask(ctx, "d", engine.ModelBound, field+value)
			require.NoError(t, err)
			require.Equal(t, field+h, m.Text)
			require.Len(t, m.Notices, 1)
			t.Run("personal ignore does not exempt the credential", func(t *testing.T) {
				bare, maskErr := second.Mask(t.Context(), "e", engine.UserInput, value)
				require.NoError(t, maskErr)
				require.Equal(t, h, bare.Text)
				require.Len(t, bare.Notices, 1)
				info, infoErr := second.Annotate(t.Context(), "e", h)
				require.NoError(t, infoErr)
				require.Len(t, info, 1)
				want := "password"
				if kind == token.KEY {
					want = "key"
				}
				require.Contains(t, bare.Notices[0], want+" in input")
				require.Contains(t, info[0], "= "+want)
			})
		})
	}
}
