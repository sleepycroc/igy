package proxy_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/cli"
	"github.com/sleepycroc/igy/internal/config"
	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/proxy"
	"github.com/sleepycroc/igy/internal/scrub"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

func replayVault(t *testing.T) (config.Config, *vault.Vault) {
	t.Helper()
	cfg := wireConfig(t)
	t.Setenv("IGY_MASTER_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	t.Setenv("OMO_CODING_AGENT_DIR", t.TempDir())
	store, err := (vault.Options{}).Create(t.Context(), cfg.Paths.VaultDB, vault.Keys{})
	require.NoError(t, err)
	return cfg, store
}

func replayInput(t *testing.T, text string) string {
	t.Helper()
	cmd := cli.NewRootCommand()
	cmd.SetArgs([]string{"hook", "omo", "input"})
	cmd.SetIn(strings.NewReader(fmt.Sprintf(`{"sessionId":"s","event":{"type":"input","text":%q}}`, text)))
	var out bytes.Buffer
	cmd.SetOut(&out)
	require.NoError(t, cmd.ExecuteContext(t.Context()))
	var result struct{ Action, Text string }
	require.NoError(t, json.Unmarshal(out.Bytes(), &result))
	require.Equal(t, "transform", result.Action)
	return result.Text
}

func replayScrub(t *testing.T, e *engine.Engine, texts []string) []string {
	t.Helper()
	opts := scrub.Options{Engine: e, Home: t.TempDir(), Offline: true}
	dir := filepath.Join(opts.Home, "projects")
	require.NoError(t, os.Mkdir(dir, 0o700))
	path := filepath.Join(dir, "replay.jsonl")
	var lines strings.Builder
	for _, text := range texts {
		fmt.Fprintf(&lines, "{\"text\":%q}\n", text)
	}
	require.NoError(t, os.WriteFile(path, []byte(lines.String()), 0o600))
	report, err := opts.Scrub(t.Context(), "claude", "")
	require.NoError(t, err)
	require.Empty(t, report.Unscrubbed)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var got []string
	for line := range strings.SplitSeq(strings.TrimSuffix(string(data), "\n"), "\n") {
		var record struct{ Text string }
		require.NoError(t, json.Unmarshal([]byte(line), &record))
		got = append(got, record.Text)
	}
	return got
}

type replayCorpus struct {
	input, want []string
}

func (c replayCorpus) check(t *testing.T, f proxy.DocumentFixture) {
	t.Helper()
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		t.Run(string(mode), func(t *testing.T) {
			stage := f
			stage.Vault = f.Vault.Staged()
			sent := stage.MaskChat(t, mode, chatBody(c.input))
			require.Equal(t, c.want, maskedUserText(t, sent, len(c.input)))
		})
	}
	t.Run("hook", func(t *testing.T) {
		for i, text := range c.input {
			got := replayInput(t, text)
			require.Equal(t, c.want[i], got, text)
			if json.Valid([]byte(text)) {
				require.True(t, json.Valid([]byte(got)), got)
			}
		}
	})
	t.Run("scrub", func(t *testing.T) {
		require.Equal(t, c.want, replayScrub(t, f.Engine, c.input))
	})
}

func TestContextReplayMatrix(t *testing.T) {
	for _, tc := range []struct{ value, protected string }{
		{"pw xx", "pw xxx"},
		{"pw ch", "pw changeme"},
		{"pw **", "pw ****"},
		{"pw $", "pw $PASSWORD"},
		{"log pa", "log password: must be 8+ chars"},
		{":tr", `{"ok":true}`},
		{":fa", `{"ok":false}`},
		{":nu", `{"ok":null}`},
		{`"color"`, `{"color":"red"}`},
		{`"ok":`, `{"ok": [42]}`},
		{"AB33", `{"note":"A\u004233","n":2}`},
		{"A/B33", `{"note":"A\/B33"}`},
		{"bash", `{"function":{"name":"bash-run"}}`},
	} {
		t.Run(tc.value, func(t *testing.T) {
			cfg, empty := replayVault(t)
			ctx := t.Context()
			before, err := engine.New(cfg, empty)
			require.NoError(t, err)
			v := tc.value
			negatives := []string{
				"é" + v, v + "한", "_" + v, "9" + v, tc.protected,
				fmt.Sprintf(`{%q:"ok"}`, v), fmt.Sprintf(`{%q:42}`, v),
				fmt.Sprintf(`{"note":%q,"n":2}`, "prefix"+v),
				fmt.Sprintf(`{"nested":%q}`, fmt.Sprintf(`{%q:"ok"}`, v)),
				fmt.Sprintf("%%%02X%s", v[0], v[1:]),
			}
			t.Run("empty", func(t *testing.T) {
				replayCorpus{negatives, negatives}.check(t, proxy.DocumentFixture{Engine: before, Vault: empty})
			})
			baseline, err := before.Restore(ctx, "", exitcheck.Command{}, tc.protected)
			require.NoError(t, err)
			require.NoError(t, empty.Close())
			first := replayInput(t, "--password '"+v+"'")
			store, err := (vault.Options{}).Open(ctx, cfg.Paths.VaultDB, vault.Keys{}.Master)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, store.Close()) })
			h, err := store.Lookup(ctx, token.PW, v)
			require.NoError(t, err)
			require.Equal(t, "--password '"+h+"'", first)
			e, err := engine.New(cfg, store)
			require.NoError(t, err)
			c := replayCorpus{input: negatives, want: append([]string(nil), negatives...)}
			for _, suffix := range []string{".", ",", ")", "\n", ""} {
				c.input = append(c.input, "say "+v+suffix)
				c.want = append(c.want, "say "+h+suffix)
			}
			if !strings.ContainsAny(v, `"\`) {
				c.input = append(c.input, fmt.Sprintf(`{"v":%q,"n":2}`, v))
				// A complete JSON record is not a free-text occurrence.
				c.want = append(c.want, fmt.Sprintf(`{"v":%q,"n":2}`, v))
			}
			c.check(t, proxy.DocumentFixture{Engine: e, Vault: store})
			result, restoreErr := e.Restore(ctx, "", exitcheck.Command{}, replayInput(t, tc.protected))
			require.NoError(t, restoreErr)
			// A populated vault can suggest a live candidate. The denial
			// and its location must not change with those suggestions.
			if baseline.Block == nil {
				require.Nil(t, result.Block)
			} else {
				require.NotNil(t, result.Block)
				require.Equal(t, baseline.Block.Reason, result.Block.Reason)
				require.Equal(t, baseline.Block.Start, result.Block.Start)
				require.Equal(t, baseline.Block.End, result.Block.End)
			}
		})
	}
}
