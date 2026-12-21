package engine_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/engine"
)

func TestThirteenRoles(t *testing.T) {
	cases := []occurrence{
		{"quoted", "curl '-u' 'demo:", "' https://example.invalid/", true},
		{"quotedLong", "curl '--user' 'demo:", "' https://example.invalid/", true},
		{"doubleQuoted", `curl "--user" "demo:`, `"`, true},
		{"grouped", "curl -sSu 'demo:", "' https://example.invalid/", true},
		{"uri", "postgresql://o'brien:", "@db.invalid/demo", true},
		{"quotedURI", `db://o"brien:`, "@host", true},
		{"noPassword", "ssh://", "@db.invalid", true},
		{"ordinaryControl", "curl -u 'demo:", "' https://example.invalid/", true},
		{"prefix", "client --username ", "", true},
		{"array", `["client","-sSu","`, `"]`, true},
	}
	checkOccurrences(t, cases)
	for _, tc := range cases {
		t.Run(tc.name+"Mixed", func(t *testing.T) {
			f := setup(t)
			h, err := f.e.Mask(t.Context(), "", engine.ToolOutput, "agent@example.invalid")
			require.NoError(t, err)
			wire := tc.before + "xxx" + tc.after + " --to " + h.Text
			assertAtomicEleven(t, f, wire)
		})
	}
}
