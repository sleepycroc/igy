//go:build darwin || linux

package cli_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOriginalRegistrationsStayUnrestricted(t *testing.T) {
	for _, origin := range []string{"detector", "add", "import"} {
		t.Run(origin, func(t *testing.T) {
			initialize(t)
			const binding = "DB_PASSWORD=tru"
			var handle string
			switch origin {
			case "detector":
				handle = strings.TrimPrefix(firstDelivery(t, "omo", binding), "DB_PASSWORD=")
			case "add":
				handle = success(t, "tru", "add", "--type", "PW")
			case "import":
				path := filepath.Join(t.TempDir(), ".env")
				require.NoError(t, os.WriteFile(path, []byte(binding+"\n"), 0o600))
				handle = strings.TrimPrefix(success(t, "", "import", path), "DB_PASSWORD -> ")
			}
			require.True(t, strings.HasPrefix(handle, "⟦PW:"), handle)
			// These are main's literal replacements, even inside a scalar.
			for _, input := range []string{`{"n":true}`, `{"tru":"trunk"}`, `xtru_9`, `tr\u0075`} {
				want := strings.ReplaceAll(strings.ReplaceAll(input, `tr\u0075`, handle), "tru", handle)
				require.Equal(t, want, firstDelivery(t, "omo", input))
			}
		})
	}
}
