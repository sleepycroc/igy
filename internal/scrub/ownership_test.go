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
	for _, tc := range []struct {
		key     string
		records []string
	}{
		{"", []string{`{"arg":"{\"arg\":\"API_KEY=Siskin726\"}"}`, "--password Siskin726"}},
		{"", []string{"--password Siskin726", `{"arg":"{\"arg\":\"API_KEY=Siskin726\"}"}`}},
		{"", []string{`{"msg":"--password \u0053iskin726","password":"API_KEY=Siskin726"}`}},
		{"Siskin726", []string{`{"password":"true","k":"API_KEY=Siskin726"}`, `{"n":true}`}},
		{"Siskin726", []string{`{"n":false}`, `{"msg":"--password als","k":"API_KEY=Siskin726"}`}},
		{"Siskin726", []string{`{"password":"ull","k":"API_KEY=Siskin726"}`, `{"n":null}`}},
		{"", []string{`{"password":"42"}`, `{"n":420}`}},
		{"", []string{`{"password":"e3"}`, `{"n":1e3}`}},
		{"Raven73", []string{option, assignment}},
		{"Raven73", []string{assignment, option}},
		{"Raven73", []string{option + "\n" + assignment}},
		{"Raven73", []string{"Authorization: Bearer Raven73", assignment}},
		{"Siskin726", []string{`{"msg":"--password \"Siskin726\""}`, "API_KEY=Siskin726"}},
		{"Siskin726", []string{`{"msg":"--password \"Siskin726\"","password":"API_KEY=Siskin726"}`}},
		{"Siskin726", []string{`{"msg":"--password \"Siskin726\"","password":"API_KEY=Siskin726","n":9}`}},
		{"Siskin726", []string{`{"msg":"--password \"$PASSWORD\""}`, "API_KEY=Siskin726"}},
		{"", []string{`{"msg":"--password \"$PASSWORD\""}`, `{"msg":"--password \"xxx\""}`}},
		{"", []string{`{"msg":"--password \"changeme\""}`, `{"msg":"--password \"${DB_PASSWORD}\""}`}},
	} {
		records := tc.records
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
			if tc.key == "" {
				require.Empty(t, list)
				require.Equal(t, raw, string(data(t, path)))
				return
			}
			require.Len(t, list, 1)
			require.Equal(t, token.KEY, list[0].Type)
			require.Equal(t, strings.ReplaceAll(raw, tc.key, list[0].Token), string(data(t, path)))
		})
	}
}
