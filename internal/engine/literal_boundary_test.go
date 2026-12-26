package engine_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

// A complete saved literal is masked even when its edge falls inside what
// would be a JSON escape unit. Preserve ordinary directory separators
// but not partial escapes. "~" marks the saved value's handle.
func TestFourteenLiteralBoundary(t *testing.T) {
	for _, tc := range []struct {
		name, value, text, want string
		json                    bool
	}{
		{"plain", "nfake-secret", `token \nfake-secret here`, `token \~ here`, false},
		{"windows", "nfake-secret", `C:\Users\nfake-secret\notes.txt`, `C:\Users\~\notes.txt`, false},
		{"quote", `"fake-secret`, `x\"fake-secret`, `x~`, false},
		{"endInside", `sample-fake\`, `path sample-fake\"x`, `path ~x`, false},
		{"hexDigits", "0", `fake\u0041Breeze`, `fake~Breeze`, false},
		{"jsonStart", "nfake-secret", `{"password":"\nfake-secret","tag":"ok"}`, `{"password":"~","tag":"ok"}`, true},
		{"jsonUnicode", "0026fake-secret", `{"password":"\u0026fake-secret"}`, `{"password":"~"}`, true},
		{"jsonEnd", `sample-fake\`, `{"password_hint":"sample-fake\"end"}`, `{"password_hint":"~end"}`, true},
		{"jsonPasswordEnd", `sample-fake\`, `{"password":"sample-fake\"end"}`, `{"password":"~"}`, true},
		{"jsonWindows", "nfake-secret", `{"path":"C:\\Users\\nfake-secret"}`, `{"path":"C:\\Users\\~"}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t)
			ctx := t.Context()
			h, err := f.v.GetOrCreate(ctx, vault.Entry{Type: token.PW, Value: tc.value})
			require.NoError(t, err)
			m, err := f.e.Mask(ctx, "", engine.ModelBound, tc.text)
			require.NoError(t, err)
			if tc.name == "jsonPasswordEnd" {
				h, err = f.v.Lookup(ctx, token.PW, `sample-fake\"end`)
				require.NoError(t, err)
			}
			require.Equal(t, strings.ReplaceAll(tc.want, "~", h), m.Text)
			// The random handle itself can contain the one-digit fixture.
			require.NotContains(t, strings.ReplaceAll(m.Text, h, "~"), tc.value)
			if tc.json {
				require.True(t, json.Valid([]byte(m.Text)), "invalid JSON: %q", m.Text)
			} else {
				restored, restoreErr := f.e.Restore(ctx, "", exitcheck.Command{}, m.Text)
				require.NoError(t, restoreErr)
				require.Nil(t, restored.Block)
				require.Equal(t, strings.ReplaceAll(tc.want, "~", tc.value), restored.Text)
			}
		})
	}
}

func TestRegisteredPathSeparators(t *testing.T) {
	for _, kind := range []token.Type{token.KEY, token.PW, token.NAME} {
		t.Run(string(kind), func(t *testing.T) {
			f := setup(t)
			const value = "night_sample"
			h, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: kind, Value: value})
			require.NoError(t, err)
			const input = `open C:\Users\x\night_sample_backup now`
			got, err := f.e.Mask(t.Context(), "", engine.ModelBound, input)
			require.NoError(t, err)
			require.Equal(t, `open C:\Users\x\`+h+`_backup now`, got.Text)
			restored, err := f.e.Restore(t.Context(), "", exitcheck.Command{}, got.Text)
			require.NoError(t, err)
			require.Nil(t, restored.Block)
			require.Equal(t, input, restored.Text)
		})
	}
}
