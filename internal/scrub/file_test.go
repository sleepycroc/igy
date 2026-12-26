package scrub

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/config"
	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/keystore"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

func fixture(t *testing.T) (Options, *vault.Vault) {
	t.Helper()
	t.Setenv("IGY_HOME", t.TempDir())
	c, err := config.Load(t.Context())
	require.NoError(t, err)
	v, err := (vault.Options{}).Create(t.Context(), c.Paths.VaultDB, vault.Keys{Master: keystore.WrappingKey{1}, Recovery: keystore.WrappingKey{2}})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, v.Close()) })
	e, err := engine.New(c, v)
	require.NoError(t, err)
	return Options{Engine: e, Home: t.TempDir()}, v
}

func data(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	return b
}

func stat(t *testing.T, path string) os.FileInfo {
	t.Helper()
	s, err := os.Stat(path)
	require.NoError(t, err)
	return s
}

func TestOfflineM2SamplesPreserveUnrelatedBytes(t *testing.T) {
	for _, h := range []string{"claude", "codex"} {
		t.Run(h, func(t *testing.T) {
			o, v := fixture(t)
			o.Offline = true
			o.Backup = true
			dir, name := "projects/project", "session.jsonl"
			if h == "codex" {
				dir = "sessions/2026/12/21"
				name = "rollout-2026-12-21T12-55-30-01a296bd-7d02-7b20-8f40-871ee7064e83.jsonl"
			}
			dir = filepath.Join(o.Home, dir)
			require.NoError(t, os.MkdirAll(dir, 0o700))
			path := filepath.Join(dir, name)
			lines := make([][]byte, 0, 4)
			for _, event := range []string{"UserPromptSubmit", "PreToolUse", "PostToolUse"} {
				sample := data(t, filepath.Join("..", "..", "docs", "design", "hook-samples", h, event+".json"))
				var b bytes.Buffer
				require.NoError(t, json.Compact(&b, sample))
				lines = append(lines, b.Bytes())
			}
			lines = append(lines, []byte(`{ "RESTORED" : [ "\u0061\/RESTORED\uD83D\uDE00" ], "n":1.400e+02 }`))
			before := bytes.Join(lines, []byte("\n"))
			require.NoError(t, os.WriteFile(path, before, 0o640))
			prior := stat(t, path)
			handle, err := v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: "RESTORED"})
			require.NoError(t, err)
			alias := filepath.Join(t.TempDir(), "config")
			require.NoError(t, os.Symlink(o.Home, alias))
			o.Home = alias
			physical, err := filepath.EvalSymlinks(path)
			require.NoError(t, err)
			r, err := o.Scrub(t.Context(), h, physical)
			require.NoError(t, err)
			require.Empty(t, r.Unscrubbed)
			require.Empty(t, r.Deferred)
			require.Len(t, r.Changed, 1)
			require.Contains(t, r.Changed[0], h+" transcript #")
			require.NotContains(t, r.Changed[0], physical)
			after := data(t, path)
			next := stat(t, path)
			require.False(t, os.SameFile(prior, next))
			require.Equal(t, prior.Mode(), next.Mode())
			require.NotContains(t, string(after), "010-0000-0000")
			spans := token.Scan(string(after))
			require.NotEmpty(t, spans)
			var phone string
			for _, s := range spans {
				if s.Token.Type() == token.PHONE {
					phone = string(after[s.Start:s.End])
					break
				}
			}
			require.NotEmpty(t, phone)
			want := strings.NewReplacer("010-0000-0000", phone, "RESTORED", handle).Replace(string(before))
			want = strings.Replace(want, "\""+handle+"\" :", "\"RESTORED\" :", 1)
			require.Equal(t, want, string(after))
			for _, line := range bytes.Split(after, []byte("\n")) {
				require.True(t, json.Valid(line))
			}
			backups, err := filepath.Glob(path + ".*.bak")
			require.NoError(t, err)
			require.Len(t, backups, 1)
			require.Equal(t, before, data(t, backups[0]))
			require.Equal(t, os.FileMode(0o600), stat(t, backups[0]).Mode().Perm())
			r, err = o.Scrub(t.Context(), h, path)
			require.NoError(t, err)
			require.Equal(t, Report{}, r)
			require.True(t, os.SameFile(next, stat(t, path)))
			entries, err := v.List(t.Context())
			require.NoError(t, err)
			for _, m := range entries {
				require.True(t, m.LastUserInput.IsZero())
			}
		})
	}
}

func TestLiveAppendBeforeAndAfterPwriteUsesSameInode(t *testing.T) {
	o, _ := fixture(t)
	path := filepath.Join(o.Home, "session.jsonl")
	const key = "ghp_FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE"
	first := "{\"a\":\"" + key + "\"}\n"
	short := "\"010-0000-0000\"\n"
	partial := "{\"p\":"
	require.NoError(t, os.WriteFile(path, []byte(first+short+partial), 0o600))
	before := stat(t, path)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, f.Close()) })
	appendNow := make(chan struct{})
	appended := make(chan error, 1)
	go func() { <-appendNow; _, e := f.WriteString("true}\n"); appended <- e }()
	j := o.replay()
	mask := j.mask
	j.mask = func(ctx context.Context, s string, field detect.TextField) (string, error) {
		if s == key {
			close(appendNow)
			if e := <-appended; e != nil {
				return "", e
			}
		}
		return mask(ctx, s, field)
	}
	var r Report
	require.NoError(t, j.jsonl(t.Context(), target{path: path, label: "test transcript"}, &r))
	// Only the incomplete record waits; the phone's token would grow the
	// line, so live mode redacts it to the same length instead.
	require.Len(t, r.Deferred, 1)
	require.Equal(t, []string{"test transcript"}, r.Changed)
	require.Empty(t, r.Unscrubbed)
	_, err = f.WriteString("false\n")
	require.NoError(t, err)
	after := data(t, path)
	require.True(t, os.SameFile(before, stat(t, path)))
	require.NotContains(t, string(after), key)
	require.True(t, json.Valid(after[:len(first)]))
	require.True(t, bytes.HasSuffix(after[:len(first)], []byte(" \n")))
	require.Equal(t, `"*************"`+"\n"+partial+"true}\nfalse\n", string(after[len(first):]))
	files, err := os.ReadDir(o.Home)
	require.NoError(t, err)
	require.Len(t, files, 1)
}
