package exitcheck_test

import (
	"testing"

	"github.com/sleepycroc/igy/internal/exitcheck"
)

func TestScriptBoundary(t *testing.T) {
	t.Parallel()
	block := []exitcheck.Reason{exitcheck.Placeholder}
	runCases(t, []credentialCase{
		{"ordinary", `sh -c 'TOKEN=$TOKEN mkdir -p xxx'`, "", nil},
		{"separate", `sh -c 'API_KEY=real; mkdir -p xxx'`, "", block},
		{"nested", `sh -c 'helper --password : xxx'`, "", block},
		{"outer", `TOKEN=$TOKEN sh -c 'helper --password : xxx'`, "", block},
		{"encoded", `{"command":"sh -c 'TOKEN=$TOKEN mkdir -p xxx'"}`, "", nil},
		{"spacedName", `password => "value" xxx`, "", block},
		{"nestedName", `sh -c 'PASSWORD => changeme'`, "", block},
	})
}
