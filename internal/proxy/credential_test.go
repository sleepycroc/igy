package proxy_test

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCommandCredentialPositionsWithholdAllValues(t *testing.T) {
	f := setup(t)
	command := `probe --user ` + f.mail + ` --password " changeme "`
	for i, x := range functionCalls("exec_command", `{"cmd":`, fmt.Sprintf(`%q}`, command)) {
		t.Run(fmt.Sprintf("command/%d", i), func(t *testing.T) {
			x.body = `{}`
			_, got := f.post(x)
			for _, bad := range []string{email, "tool_use", "tool_calls", "function_call", "[igy] restored:"} {
				require.NotContains(t, got, bad)
			}
			require.Contains(t, got, "[igy] blocked: credential placeholder.")
		})
	}
	item := `{"type":"local_shell_call","status":"completed","id":"lsh","action":{"type":"exec","env":{},"command":["prog","--user","` + f.mail + `","--password","changeme"]}}`
	for i, reply := range responsesPair(item, "completed") {
		t.Run(fmt.Sprintf("argv/%d", i), func(t *testing.T) {
			_, got := f.post(exchange{path: resp, body: `{}`, reply: reply})
			require.NotContains(t, got, email)
			require.NotContains(t, got, "local_shell_call")
			require.Contains(t, got, "[igy] blocked: credential placeholder.")
		})
	}
}

func TestShortOptionInArgvDoesNotImplyPassword(t *testing.T) {
	f := setup(t)
	item := `{"type":"local_shell_call","id":"lsh","action":{"type":"exec","command":["mkdir","-p","xxx"]}}`
	for _, reply := range responsesPair(item, "completed") {
		_, got := f.post(exchange{path: resp, body: `{}`, reply: reply})
		require.JSONEq(t, item, string(snapshotItems(t, got)[0]))
	}
}
