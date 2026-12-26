package proxy_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/config"
	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/proxy"
	"github.com/sleepycroc/igy/internal/scrub"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

const siblingKey = "Siskin726"

type documentCase struct {
	text, password string
	depth          int
	key            bool
	assignmentOnly bool
}

func TestDecodedPasswordDocuments(t *testing.T) {
	cfg := wireConfig(t)
	// Snapshot only after Close has flushed the empty database. Each case
	// opens a private copy; migrations and key generation run just once.
	seed, err := (vault.Options{}).Create(t.Context(), cfg.Paths.VaultDB, vault.Keys{})
	require.NoError(t, err)
	require.NoError(t, seed.Close())
	empty, err := os.ReadFile(cfg.Paths.VaultDB)
	require.NoError(t, err)
	matrix := func(c documentCase) {
		t.Helper()
		t.Run(c.text, func(t *testing.T) {
			t.Parallel()
			c.exercise(t, cfg, empty)
		})
	}
	passwords := []string{"chestnut", "Kestrel73", siblingKey, "초록달빛", "A%43D55", `A\B33`, `A\\B33`, `A"B33`}
	visible := []string{
		"1709", "3.14", "-7", "true", "false", "null",
		"", `\`, `\\`, `"`, `,`, `;`, `:`, "x", "xxx", "****", "changeme",
		"<your-password>", "$PASSWORD", "${DB_PASSWORD}", "$VAR", "${VAR}",
	}
	for _, value := range passwords {
		wrapCommands(value, value, matrix)
	}
	for _, value := range visible {
		wrapCommands(value, "", matrix)
	}
	// Keep the explicit regressions on the full HTTP and commit paths.
	run := func(c documentCase) {
		t.Helper()
		t.Run(c.text, func(t *testing.T) {
			for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly, "scrub"} {
				t.Run(string(mode), func(t *testing.T) {
					f := openDocument(t, cfg, empty)
					if mode == "scrub" {
						c.scrub(t, f)
						return
					}
					wire := fixture{t: t, cfg: cfg, v: f.Vault}
					c.check(t, f, wire.postUserText(mode, c.text)[0])
				})
			}
		})
	}
	for _, scalar := range []string{"42", "true", "false", "null"} {
		run(documentCase{text: fmt.Sprintf(`{"password":%q,"n":%s}`, scalar, scalar)})
		run(documentCase{text: fmt.Sprintf(`{"msg":"--password %s","n":%s}`, scalar, scalar), depth: 1})
	}
	run(documentCase{text: `{"password":"{\"msg\":\"hello\"}","n":4}`})
	for _, value := range []string{"****", "xxx", "changeme", "$PASSWORD", "Kestrel73"} {
		run(documentCase{text: fmt.Sprintf(`{"arg":"tool: {\"arg\":\"--password %s\\nend\"}"}`, value)})
	}
	for _, doc := range []string{
		`{"msg":"--password A\u004233","password":"API_KEY=Siskin726"}`,
		`{"password":"A\/B33","k":"API_KEY=Siskin726"}`,
		`{"password":"42","n":420,"k":"API_KEY=Siskin726"}`,
		`{"password":"tru","n":true,"k":"API_KEY=Siskin726"}`,
	} {
		run(documentCase{text: doc, key: true})
	}
}

func wrapCommands(value, password string, run func(documentCase)) {
	for _, pattern := range []string{`--password %s`, `--password "%s"`, `password: %s`, `pw %s`} {
		text := fmt.Sprintf(pattern, value)
		for depth := range 4 {
			for _, fields := range []string{
				"", `,"n":9`, `,"password":"API_KEY=Siskin726"`, `,"password":"API_KEY=Siskin726","n":9`,
			} {
				c := documentCase{text: text, depth: depth, password: password, key: strings.Contains(fields, siblingKey)}
				if c.key && value == siblingKey {
					c.password = ""
				}
				if fields != "" {
					c.text = fmt.Sprintf(`{"msg":%q%s}`, text, fields)
					c.depth++
				}
				if c.depth > 1 || c.depth == 1 && strings.ContainsAny(value, `\"`) {
					c.password = ""
				}
				run(c)
			}
			text = fmt.Sprintf(`{"msg":%q}`, text)
		}
	}
}

func openDocument(t *testing.T, cfg config.Config, empty []byte) proxy.DocumentFixture {
	t.Helper()
	cfg.Paths.VaultDB = filepath.Join(t.TempDir(), "vault.db")
	require.NoError(t, os.WriteFile(cfg.Paths.VaultDB, empty, 0o600))
	v, err := (vault.Options{}).Open(t.Context(), cfg.Paths.VaultDB, vault.Keys{}.Master)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, v.Close()) })
	e, err := engine.New(cfg, v)
	require.NoError(t, err)
	return proxy.DocumentFixture{Engine: e, Vault: v}
}

func (c documentCase) exercise(t *testing.T, cfg config.Config, empty []byte) {
	t.Helper()
	f := openDocument(t, cfg, empty)
	body := chatBody([]string{c.text})
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		t.Run(string(mode), func(t *testing.T) {
			stage := f
			stage.Vault = f.Vault.Staged()
			sent := stage.MaskChat(t, mode, body)
			require.NotContains(t, sent, fake)
			require.NotContains(t, sent, email)
			c.check(t, stage, maskedUserText(t, sent, 1)[0])
		})
	}
	// Only scrub commits. Both request stages above were discarded.
	t.Run("scrub", func(t *testing.T) { c.scrub(t, f) })
}

func (c documentCase) check(t *testing.T, f proxy.DocumentFixture, got string) {
	t.Helper()
	ctx := t.Context()
	v := f.Vault
	e := f.Engine.With(v)
	want := c.text
	entries, err := v.List(ctx)
	require.NoError(t, err)
	expected := make(map[token.Type]string)
	if c.key {
		expected[token.KEY] = siblingKey
	}
	if c.password != "" {
		expected[token.PW] = c.password
	}
	require.Len(t, entries, len(expected))
	for _, entry := range entries {
		value, ok := expected[entry.Type]
		require.True(t, ok, entry.Token)
		delete(expected, entry.Type)
		res, resolveErr := v.Resolve(ctx, entry.Token)
		require.NoError(t, resolveErr)
		require.Equal(t, value, res.Value)
		spelling := value
		for range c.depth {
			q := fmt.Sprintf("%q", spelling)
			spelling = q[1 : len(q)-1]
		}
		if c.assignmentOnly && entry.Type == token.KEY {
			require.Contains(t, want, "API_KEY="+spelling)
			want = strings.Replace(want, "API_KEY="+spelling, "API_KEY="+entry.Token, 1)
		} else {
			want = strings.ReplaceAll(want, spelling, entry.Token)
		}
	}
	require.Equal(t, want, got)
	layer := got
	for range c.depth {
		var doc struct{ Msg string }
		require.NoError(t, json.Unmarshal([]byte(layer), &doc))
		layer = doc.Msg
	}
	restored, restoreErr := e.Restore(ctx, "", exitcheck.Command{}, got)
	require.NoError(t, restoreErr)
	if restored.Block != nil {
		// Explicit placeholders remain subject to the execution policy.
		// Masking must never introduce a refusal for an allowed original.
		require.Empty(t, c.password)
		original, originalErr := e.Restore(ctx, "", exitcheck.Command{}, c.text)
		require.NoError(t, originalErr)
		require.NotNil(t, original.Block)
		require.Equal(t, original.Block.Reason, restored.Block.Reason)
		return
	}
	require.Equal(t, c.text, restored.Text)
}

func (c documentCase) scrub(t *testing.T, f proxy.DocumentFixture) {
	t.Helper()
	opts := scrub.Options{Engine: f.Engine, Home: t.TempDir(), Offline: true}
	dir := filepath.Join(opts.Home, "projects")
	require.NoError(t, os.Mkdir(dir, 0o700))
	path := filepath.Join(dir, "case.jsonl")
	require.NoError(t, os.WriteFile(path, fmt.Appendf(nil, "{\"text\":%q}\n", c.text), 0o600))
	report, err := opts.Scrub(t.Context(), "claude", "")
	require.NoError(t, err)
	require.Empty(t, report.Unscrubbed)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var record struct{ Text string }
	require.NoError(t, json.Unmarshal(data, &record))
	// Scrub learns the sibling assignment contextually. Its bare copy
	// inside another serialized record must remain byte-for-byte intact.
	// The proxy's decoded walker instead finds the KEY with main's detector.
	c.assignmentOnly = c.depth > 1
	c.check(t, f, record.Text)
}
