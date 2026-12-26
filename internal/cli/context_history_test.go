//go:build darwin || linux

package cli_test

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/config"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

func TestContextKeepsMigratedName(t *testing.T) {
	initialize(t)
	const person = "MarySwiftson"
	handle := success(t, person, "add", "--type", "NAME")
	cfg, err := config.Load(t.Context())
	require.NoError(t, err)
	// Keep the sealed NAME and its aliases in the pre-origin schema.
	db, err := sql.Open("sqlite", cfg.Paths.VaultDB)
	require.NoError(t, err)
	_, err = db.ExecContext(t.Context(), `ALTER TABLE entries DROP COLUMN contextual; UPDATE header SET version=1`)
	require.NoError(t, err)
	require.NoError(t, db.Close())
	writeName := func(id int) {
		t.Helper()
		payload := fmt.Sprintf(`{"hook_event_name":"PreToolUse","session_id":"s","tool_use_id":"w%d",`+
			`"tool_name":"Write","tool_input":{"file_path":"/nonexistent/demo/src.go","content":%q}}`, id, handle)
		var result struct {
			HookSpecificOutput struct {
				PermissionDecision string
				UpdatedInput       struct{ Content string }
			}
		}
		reply := success(t, payload, "hook", "claude", "PreToolUse")
		require.NoError(t, json.Unmarshal([]byte(reply), &result))
		require.NotEqual(t, "deny", result.HookSpecificOutput.PermissionDecision)
		require.Equal(t, person, result.HookSpecificOutput.UpdatedInput.Content)
	}
	writeName(1)
	for i, value := range []string{"Swift", "NAME"} {
		first := firstDelivery(t, "omo", "--password "+value)
		require.Contains(t, first, "⟦PW:")
		require.Equal(t, handle, firstDelivery(t, "omo", handle))
		require.Equal(t, handle, firstDelivery(t, "omo", person))
		writeName(i + 2)
	}
}

func TestDeleteContextPassword(t *testing.T) {
	initialize(t)
	h := strings.TrimPrefix(firstDelivery(t, "omo", "--password Swift7"), "--password ")
	id, err := token.Parse(h)
	require.NoError(t, err)
	require.Equal(t, token.PW, id.Type())
	require.Equal(t, h, firstDelivery(t, "omo", "Swift7"))
	success(t, "", "delete", "--yes", h)
	v := opened(t)
	r, err := v.Resolve(t.Context(), h)
	require.NoError(t, err)
	require.Equal(t, vault.Deleted, r.Status)
	denied, err := v.Denied(t.Context(), token.PW, "Swift7")
	require.NoError(t, err)
	require.True(t, denied)
}

func TestExplicitContextPromotion(t *testing.T) {
	for _, command := range []string{"add", "import"} {
		t.Run(command, func(t *testing.T) {
			initialize(t)
			first := firstDelivery(t, "omo", "--password Swift7")
			handle := strings.TrimPrefix(first, "--password ")
			require.Contains(t, handle, "⟦PW:")
			require.Equal(t, "Swi%66t7", firstDelivery(t, "omo", "Swi%66t7"))
			switch command {
			case "add":
				require.Equal(t, handle, success(t, "Swift7", "add", "--type", "PW"))
			case "import":
				path := filepath.Join(t.TempDir(), "test.env")
				require.NoError(t, os.WriteFile(path, []byte("API_KEY=Swift7\n"), 0o600))
				require.Equal(t, "API_KEY -> "+handle, success(t, "", "import", path))
			}
			require.Equal(t, handle, firstDelivery(t, "omo", "Swi%66t7"))
		})
	}
}
