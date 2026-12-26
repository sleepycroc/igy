package scrub

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/token"
)

func TestOriginalOwnershipAcrossRecords(t *testing.T) {
	const option = "client --password Raven73"
	const assignment = "API_KEY=Raven73"
	for _, records := range [][]string{
		{option, assignment},
		{assignment, option},
		{option + "\n" + assignment},
		{"Authorization: Bearer Raven73", assignment},
	} {
		t.Run(strings.Join(records, "/"), func(t *testing.T) {
			o, v := fixture(t)
			o.Offline = true
			dir := filepath.Join(o.Home, "projects")
			require.NoError(t, os.MkdirAll(dir, 0o700))
			path := filepath.Join(dir, "test.jsonl")
			lines := make([]string, len(records))
			for i, text := range records {
				lines[i] = fmt.Sprintf("{\"text\":%q}\n", text)
			}
			raw := strings.Join(lines, "")
			require.NoError(t, os.WriteFile(path, []byte(raw), 0o600))
			r, err := o.Scrub(t.Context(), "claude", "")
			require.NoError(t, err)
			require.Empty(t, r.Unscrubbed)
			list, err := v.List(t.Context())
			require.NoError(t, err)
			require.Len(t, list, 1)
			require.Equal(t, token.KEY, list[0].Type)
			require.Equal(t, strings.ReplaceAll(raw, "Raven73", list[0].Token), string(data(t, path)))
		})
	}
}
