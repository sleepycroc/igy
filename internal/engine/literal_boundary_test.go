package engine_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

// A complete saved literal is masked even when its edge falls inside what
// would be a JSON escape unit. The replacement widens to the whole unit, so
// JSON input stays valid; "~" marks the saved value's handle.
func TestFourteenLiteralBoundary(t *testing.T) {
	for _, tc := range []struct {
		name, value, text, want string
		json                    bool
	}{
		{"plain", "nfake-secret", `token \nfake-secret here`, `token ~ here`, false},
		{"windows", "nfake-secret", `C:\Users\nfake-secret\notes.txt`, `C:\Users~\notes.txt`, false},
		{"quote", `"fake-secret`, `x\"fake-secret`, `x~`, false},
		{"endInside", `sample-fake\`, `path sample-fake\"x`, `path ~x`, false},
		{"jsonStart", "nfake-secret", `{"password":"\nfake-secret","tag":"ok"}`, `{"password":"~","tag":"ok"}`, true},
		{"jsonUnicode", "0026fake-secret", `{"password":"\u0026fake-secret"}`, `{"password":"~"}`, true},
		{"jsonEnd", `sample-fake\`, `{"password":"sample-fake\"end"}`, `{"password":"~end"}`, true},
		{"jsonWindows", "nfake-secret", `{"path":"C:\\Users\\nfake-secret"}`, `{"path":"C:\\Users\\~"}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t)
			ctx := t.Context()
			h, err := f.v.GetOrCreate(ctx, vault.Entry{Type: token.PW, Value: tc.value})
			require.NoError(t, err)
			m, err := f.e.Mask(ctx, "", engine.ModelBound, tc.text)
			require.NoError(t, err)
			require.Equal(t, strings.ReplaceAll(tc.want, "~", h), m.Text)
			require.NotContains(t, m.Text, tc.value)
			if tc.json {
				require.True(t, json.Valid([]byte(m.Text)), "invalid JSON: %q", m.Text)
			}
		})
	}
}
