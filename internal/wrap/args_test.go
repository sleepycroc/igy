//go:build darwin || linux

package wrap

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/token"
)

func TestPositionalAndUnclassifiedArguments(t *testing.T) {
	r, w, claude := fixture(t)
	t.Setenv("FAKE_EXIT", "0")
	codex := filepath.Join(filepath.Dir(claude), "codex")
	require.NoError(t, os.Link(claude, codex))
	for _, tc := range []struct {
		path string
		args []string
	}{
		{claude, nil},
		{claude, []string{"--model", "haiku"}},
		{claude, []string{"--"}},
		{claude, []string{"-p"}},
		{claude, []string{"--print"}},
		{codex, nil},
		{codex, []string{"exec"}},
		{codex, []string{"e"}},
		{codex, []string{"--future-option"}},
	} {
		t.Run(filepath.Base(tc.path)+strings.Join(tc.args, "_"), func(t *testing.T) {
			r.Input = strings.NewReader("")
			code, err := r.Run(t.Context(), tc.path, append(tc.args, fakeKey+" 한글"))
			require.NoError(t, err)
			require.Zero(t, code)
			b, err := os.ReadFile(w.path)
			require.NoError(t, err)
			fields := strings.Split(string(b), "\x00")
			require.Equal(t, tc.args, append([]string(nil), fields[:len(fields)-1]...))
			handle, found := strings.CutSuffix(fields[len(fields)-1], " 한글")
			require.True(t, found)
			_, err = token.Parse(handle)
			require.NoError(t, err)
		})
	}
}
