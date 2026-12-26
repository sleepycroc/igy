package proxy_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/proxy"
	"github.com/sleepycroc/igy/internal/scrub"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

func learnedFixture(t *testing.T, value string) (proxy.DocumentFixture, string) {
	t.Helper()
	cfg, empty := replayVault(t)
	require.NoError(t, empty.Close())
	first := replayInput(t, "--password '"+value+"'")
	store, err := (vault.Options{}).Open(t.Context(), cfg.Paths.VaultDB, vault.Keys{}.Master)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	h, err := store.Lookup(t.Context(), token.PW, value)
	require.NoError(t, err)
	require.Equal(t, "--password '"+h+"'", first)
	e, err := engine.New(cfg, store)
	require.NoError(t, err)
	return proxy.DocumentFixture{Engine: e, Vault: store}, h
}

func TestContextJSONLines(t *testing.T) {
	f, _ := learnedFixture(t, `"color"`)
	lines := make([]string, 0, 12)
	for _, next := range []string{`"red"`, `123`, `{"color":"red"}`, `["blue"]`, `false`, `null`} {
		lines = append(lines, "\"color\"\n"+next, next+"\r\n  \"color\" ")
	}
	replayCorpus{lines, lines}.check(t, f)
}

func TestContextCommandParity(t *testing.T) {
	f, h := learnedFixture(t, "Swift7")
	for _, end := range []string{"xxx", "changeme", "placeholder", "ok"} {
		t.Run(end, func(t *testing.T) {
			command := "echo Swift7; echo " + end
			want := command
			if end == "ok" {
				want = strings.Replace(command, "Swift7", h, 1)
			}
			replayCorpus{[]string{command}, []string{want}}.check(t, f)
			result, err := f.Engine.Restore(t.Context(), "", exitcheck.Command{}, want)
			require.NoError(t, err)
			require.Nil(t, result.Block)
			require.Equal(t, command, result.Text)
		})
	}
}

func TestContextProtocolMatrix(t *testing.T) {
	for _, value := range []string{"Swift7", "command"} {
		t.Run(value, func(t *testing.T) {
			f, h := learnedFixture(t, value)
			records := make([]string, 0, 12)
			for _, key := range []string{"id", "name", "tool_use_id", "tool_call_id", "call_id", "tool_name"} {
				records = append(records, fmt.Sprintf(`{%q:"call-%s"}`, key, value))
			}
			for _, key := range []string{"parameters", "input_schema"} {
				records = append(records, fmt.Sprintf(
					`{%q:{"type":"object","required":[%q],"properties":{%q:{"enum":[%q],"description":%q,"text":%q}}}}`,
					key, value, value, value, value, value))
			}
			records = append(records, fmt.Sprintf(`{%q:"unchanged","enum":[%q],"required":[%q]}`, value, value, value))
			records = append(records, fmt.Sprintf(`{"id":"--password %s"}`, value),
				fmt.Sprintf(`{"parameters":{"properties":{"option":{"description":"--password %s"}}}}`, value))
			// The same bytes can arrive as a prompt, as a transcript text
			// field, or as native protocol fields of the outer record.
			replayCorpus{records, records}.check(t, f)
			for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
				t.Run(string(mode)+"-native", func(t *testing.T) {
					stage := proxy.DocumentFixture{Engine: f.Engine, Vault: f.Vault.Staged()}
					body := `{"tools":[` + strings.Join(records, ",") + `],"messages":[{"role":"user","content":"say ` + value + `."}]}`
					sent := stage.MaskChat(t, mode, body)
					var got struct{ Tools []json.RawMessage }
					require.NoError(t, json.Unmarshal([]byte(sent), &got))
					require.Len(t, got.Tools, len(records))
					for i, raw := range got.Tools {
						require.JSONEq(t, records[i], string(raw))
					}
					require.Equal(t, []string{"say " + h + "."}, maskedUserText(t, sent, 1))
				})
			}
			records = append(records, `{"text":"say `+value+`.","command":"echo `+value+`"}`)
			want := append([]string(nil), records...)
			want[len(want)-1] = `{"text":"say ` + h + `.","command":"echo ` + h + `"}`
			require.Equal(t, want, scrubNative(t, f.Engine, records))
		})
	}
}

func scrubNative(t *testing.T, e *engine.Engine, records []string) []string {
	t.Helper()
	o := scrub.Options{Engine: e, Home: t.TempDir(), Offline: true}
	dir := filepath.Join(o.Home, "projects")
	require.NoError(t, os.Mkdir(dir, 0o700))
	path := filepath.Join(dir, "input.jsonl")
	require.NoError(t, os.WriteFile(path, []byte(strings.Join(records, "\n")+"\n"), 0o600))
	report, err := o.Scrub(t.Context(), "claude", "")
	require.NoError(t, err)
	require.Empty(t, report.Unscrubbed)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
}

func TestContextAnthropicLinkage(t *testing.T) {
	f, h := learnedFixture(t, "Swift7")
	cfg := wireConfig(t)
	wire := fixture{t: t, cfg: cfg, v: f.Vault}
	const body = `{"messages":[{"role":"assistant","content":[{"type":"tool_use","name":"bash",` +
		`"id":"call-Swift7","input":{"command":"echo Swift7"}}]},` +
		`{"role":"user","content":[{"type":"tool_result","tool_use_id":"call-Swift7","content":"ok"}]}]}`
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		sent, _ := wire.post(exchange{mode: mode, path: anth, body: body, reply: `{"content":[]}`})
		require.True(t, json.Valid([]byte(sent)))
		require.Contains(t, sent, `"id":"call-Swift7"`)
		require.Contains(t, sent, `"tool_use_id":"call-Swift7"`)
		require.Contains(t, sent, `"command":"echo `+h+`"`)
	}
}

func TestContextSerializedCommands(t *testing.T) {
	f, h := learnedFixture(t, "Swift7")
	for _, tc := range []struct{ command, want string }{
		{"echo Swift7", "echo " + h},
		{`echo "Swift7"`, `echo "` + h + `"`},
		{"echo Swift7; echo xxx", "echo Swift7; echo xxx"},
	} {
		args := fmt.Sprintf(`{"command":%q,"id":"call-Swift7","other":"Swift7"}`, tc.command)
		want := fmt.Sprintf(`{"command":%q,"id":"call-Swift7","other":"Swift7"}`, tc.want)
		wrap := func(s string) string {
			return fmt.Sprintf(`{"arguments":%q,"name":"bash"}`, s)
		}
		require.Equal(t, []string{wrap(want)}, scrubNative(t, f.Engine, []string{wrap(args)}))
		for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
			stage := proxy.DocumentFixture{Engine: f.Engine, Vault: f.Vault.Staged()}
			body := `{"messages":[{"role":"assistant","tool_calls":[{"id":"call-Swift7","type":"function",` +
				`"function":` + wrap(args) + `}]},{"role":"tool","tool_call_id":"call-Swift7","content":"ok"}]}`
			sent := stage.MaskChat(t, mode, body)
			require.True(t, json.Valid([]byte(sent)))
			require.Contains(t, sent, wrap(want))
			require.Contains(t, sent, `"id":"call-Swift7"`)
			require.Contains(t, sent, `"tool_call_id":"call-Swift7"`)
		}
	}
}

func TestContextFirstCommand(t *testing.T) {
	cfg, v := replayVault(t)
	t.Cleanup(func() { require.NoError(t, v.Close()) })
	e, err := engine.New(cfg, v)
	require.NoError(t, err)
	const command = `{"arguments":"{\"command\":\"client --password Fir77\"}","name":"bash"}`
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		t.Run(string(mode), func(t *testing.T) {
			stage := proxy.DocumentFixture{Engine: e, Vault: v.Staged()}
			body := `{"messages":[{"role":"assistant","tool_calls":[{"id":"a","type":"function",` +
				`"function":` + command + `}]},{"role":"tool","tool_call_id":"a","content":"ok"}]}`
			got := stage.MaskChat(t, mode, body)
			h, lookupErr := stage.Vault.Lookup(t.Context(), token.PW, "Fir77")
			require.NoError(t, lookupErr)
			require.Contains(t, got, strings.Replace(command, "Fir77", h, 1))
		})
	}
	got := scrubNative(t, e, []string{command})
	h, err := v.Lookup(t.Context(), token.PW, "Fir77")
	require.NoError(t, err)
	require.Equal(t, []string{strings.Replace(command, "Fir77", h, 1)}, got)
}

func TestContextRespectsExistingNames(t *testing.T) {
	cfg, v := replayVault(t)
	t.Cleanup(func() { require.NoError(t, v.Close()) })
	e, err := engine.New(cfg, v)
	require.NoError(t, err)
	f := proxy.DocumentFixture{Engine: e, Vault: v}
	var c replayCorpus
	for _, person := range []string{"MarySwiftson", "Mary Swift Jones"} {
		handle, addErr := v.GetOrCreate(t.Context(), vault.Entry{Type: token.NAME, Value: person})
		require.NoError(t, addErr)
		c.input = append(c.input, person, handle)
		c.want = append(c.want, handle, handle)
	}
	t.Run("before", func(t *testing.T) { c.check(t, f) })
	for _, value := range []string{"Swift", "NAME"} {
		require.Contains(t, replayInput(t, "--password "+value), "⟦PW:")
	}
	t.Run("after", func(t *testing.T) { c.check(t, f) })
	for i, handle := range c.want {
		if i%2 == 0 {
			r, restoreErr := e.Restore(t.Context(), "", exitcheck.File("/nonexistent/demo/src.go"), handle)
			require.NoError(t, restoreErr)
			require.Nil(t, r.Block)
			require.Equal(t, c.input[i], r.Text)
		}
	}
}
