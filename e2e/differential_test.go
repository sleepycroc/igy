//go:build e2e && differential && (darwin || linux)

package e2e_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/token"
)

// Run with IGY_BASELINE and IGY_CANDIDATE pointing at separately built CLIs.
// Compare individual occurrences, not random handles or total mask counts.
func TestOriginalCoverage(t *testing.T) {
	base, head := os.Getenv("IGY_BASELINE"), os.Getenv("IGY_CANDIDATE")
	require.True(t, filepath.IsAbs(base) && filepath.IsAbs(head))
	require.NotEqual(t, base, head)
	for _, encoding := range []string{`\u%04x`, "%%%02X"} {
		input := originalCorpus(encoding)
		for _, surface := range []string{
			"argv", "pipe", "omo", "omo-result", "claude-post", "claude", "codex",
			"registered/omo-result", "registered/claude-post",
			"restore/v1/messages", "restore/v1/chat/completions", "restore/v1/responses",
			"mask-only/v1/messages", "mask-only/v1/chat/completions", "mask-only/v1/responses",
		} {
			t.Run(encoding+"/"+surface, func(t *testing.T) {
				before := deliverCorpus(t, base, surface, input)
				after := deliverCorpus(t, head, surface, input)
				require.Len(t, before, len(input))
				require.Len(t, after, len(input))
				require.Equal(t, input[0], after[0])
				for i := range before {
					if len(token.Scan(before[i])) > len(token.Scan(after[i])) {
						t.Errorf("lost baseline mask for %q: main %q, candidate %q", input[i], before[i], after[i])
					}
				}
				for i := 1; i < len(input); i += 2 {
					// Post hooks inspect a serialized object, not separate
					// assignment lines. Compare those fields with main and
					// separately exercise both registrations below.
					if (surface == "omo-result" || surface == "claude-post") &&
						strings.Contains(input[i], "=") && before[i] == input[i] && after[i] == input[i] {
						require.Equal(t, before[i+1], after[i+1])
						continue
					}
					spans := token.Scan(after[i])
					require.Len(t, spans, 1, after[i])
					require.NoError(t, spans[0].Err)
					h := after[i][spans[0].Start:spans[0].End]
					prefix := input[i][:strings.IndexAny(input[i], " =")+1]
					require.Equal(t, prefix+h, after[i])
					want := "prior " + h + "_backup"
					require.Equal(t, want, after[i+1], "copy of %s", input[i])
				}
			})
		}
	}
}

func TestEscapedNeighbors(t *testing.T) {
	base, head := os.Getenv("IGY_BASELINE"), os.Getenv("IGY_CANDIDATE")
	require.True(t, filepath.IsAbs(base) && filepath.IsAbs(head))
	require.NotEqual(t, base, head)
	for _, mode := range []string{"restore", "mask-only"} {
		for _, route := range []string{"/v1/messages", "/v1/chat/completions", "/v1/responses"} {
			t.Run(mode+route, func(t *testing.T) {
				lines, expected := neighborCorpus()
				deliver := func(binary string) [][]string {
					s := sandbox{binary, t.TempDir(), t.TempDir()}
					s.run(t, "", "init")
					// NAME is registration-only. Every other kind is fresh.
					s.run(t, "Jane Sample", "add", "--type", "NAME")
					return proxyCorpus(t, s, mode, route, lines, 2)
				}
				before, after := deliver(base), deliver(head)
				for pass, fields := range after {
					checkNeighbors(t, pass, lines, expected, before[pass], fields)
				}
				require.Equal(t, after[0], after[1])
			})
		}
	}
}

func checkNeighbors(t *testing.T, pass int, lines, expected, before, fields []string) {
	t.Helper()
	require.Len(t, fields, len(lines))
	require.Len(t, before, len(lines))
	require.Equal(t, lines[0], fields[0])
	var handle string
	for i := 1; i < len(fields); i++ {
		spans := token.Scan(fields[i])
		require.Len(t, spans, 1, "pass %d: %s", pass, lines[i])
		require.NoError(t, spans[0].Err)
		if !strings.HasPrefix(lines[i], "open ") {
			handle = fields[i][spans[0].Start:spans[0].End]
		}
		want := strings.Replace(expected[i], "~", handle, 1)
		if fields[i] != want || len(token.Scan(before[i])) > len(spans) {
			t.Errorf("pass %d input %q: main %q, got %q, want %q", pass, lines[i], before[i], fields[i], want)
		}
	}
}

func neighborCorpus() ([]string, []string) {
	values := []struct{ prefix, value, mark string }{
		{"use ", "USER@example.org", "@"},
		{"API_KEY=", "foo_BarDemo12", "_"},
		{"API_KEY=", "u0041_BarDemo12", "_"},
		{"DB_PASSWORD=", "night_secret123", "_"},
		{"DB_PASSWORD=", "tab_secret123", "_"},
		{"DB_PASSWORD=", "bob_secret123", "_"},
		{"DB_PASSWORD=", "red_secret123", "_"},
		{"use ", "010-1234-5678", "-"},
		{"use ", "4111-1111-1111-1111", "-"},
		{"use ", "900101-1234567", "-"},
		{"use ", "Jane Sample", " "},
	}
	lefts := []string{`\`, "/", ":", "_", "-", ".", `\\`, `\"`, `\/`, `\u005c`}
	rights := []string{"", "_backup", ".txt", "-copy", `\next`, "/next", ":end"}
	size := 1 + len(values)*(1+len(lefts)*len(rights))
	lines, expected := make([]string, 1, size), make([]string, 1, size)
	lines[0], expected[0] = `folder C:\src`, `folder C:\src`
	for _, v := range values {
		lines = append(lines, v.prefix+v.value)
		expected = append(expected, v.prefix+"~")
		escaped := strings.Replace(v.value, v.mark, fmt.Sprintf(`\u%04x`, v.mark[0]), 1)
		for _, left := range lefts {
			for _, right := range rights {
				prefix := `open C:\Users\x` + left
				lines = append(lines, prefix+escaped+right+" now")
				expected = append(expected, prefix+"~"+right+" now")
			}
		}
	}
	return lines, expected
}

func originalCorpus(encoding string) []string {
	lines := make([]string, 1, 13)
	lines[0] = `folder C:\src`
	for _, v := range []struct{ prefix, value, mark string }{
		{"use ", "USER@example.org", "@"},
		{"API_KEY=", "foo_BarDemo12", "_"},
		{"DB_PASSWORD=", "night_secret123", "_"},
		{"use ", "010-1234-5678", "-"},
		{"use ", "4111-1111-1111-1111", "-"},
		{"use ", "900101-1234567", "-"},
	} {
		copyOf := strings.Replace(v.value, v.mark, fmt.Sprintf(encoding, v.mark[0]), 1)
		lines = append(lines, v.prefix+v.value, "prior "+copyOf+"_backup")
	}
	return lines
}

func deliverCorpus(t *testing.T, binary, surface string, lines []string) []string {
	t.Helper()
	s := sandbox{binary, t.TempDir(), t.TempDir()}
	s.run(t, "", "init")
	if hook, registered := strings.CutPrefix(surface, "registered/"); registered {
		s.run(t, "foo_BarDemo12", "add", "--type", "KEY")
		s.run(t, "night_secret123", "add", "--type", "PW")
		surface = hook
	}
	text := strings.Join(lines, "\n")
	switch surface {
	case "argv", "pipe":
		if surface == "argv" {
			args := make([]string, 0, 5+len(lines))
			args = append(args, "run", "/bin/sh", "-c", `printf '%s\n' "$@" > witness`, "child")
			s.run(t, "", append(args, lines...)...)
		} else {
			s.run(t, text, "run", "/bin/sh", "-c", "/bin/cat > witness")
		}
		data, err := os.ReadFile(filepath.Join(s.home, "witness"))
		require.NoError(t, err)
		return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	case "omo", "omo-result", "claude-post":
		return hookCorpus(t, s, surface, text)
	case "claude", "codex":
		return scrubCorpus(t, s, surface, lines)
	default:
		mode, route, _ := strings.Cut(surface, "/")
		return proxyCorpus(t, s, mode, "/"+route, lines, 1)[0]
	}
}

func hookCorpus(t *testing.T, s sandbox, surface, text string) []string {
	t.Helper()
	adapter, event := "omo", "input"
	body := fmt.Sprintf(`{"sessionId":"s","event":{"type":"input","text":%q}}`, text)
	switch surface {
	case "omo-result":
		event = "tool_result"
		body = fmt.Sprintf(`{"sessionId":"s","event":{"type":"tool_result","toolName":"bash",`+
			`"toolCallId":"r","content":[{"type":"text","text":%q}]}}`, text)
	case "claude-post":
		adapter, event = "claude", "PostToolUse"
		body = fmt.Sprintf(`{"session_id":"s","hook_event_name":"PostToolUse","tool_name":"Bash",`+
			`"tool_response":{"stdout":%q,"stderr":"","interrupted":false}}`, text)
	}
	var out struct {
		Text               string
		HookSpecificOutput struct{ UpdatedToolOutput struct{ Stdout string } }
		Content            []struct{ Text string }
	}
	require.NoError(t, json.Unmarshal([]byte(s.run(t, body, "hook", adapter, event)), &out))
	switch surface {
	case "omo-result":
		require.NotEmpty(t, out.Content)
		out.Text = out.Content[0].Text
	case "claude-post":
		out.Text = out.HookSpecificOutput.UpdatedToolOutput.Stdout
	}
	return strings.Split(out.Text, "\n")
}

func scrubCorpus(t *testing.T, s sandbox, harness string, lines []string) []string {
	t.Helper()
	dir, pattern := ".claude/projects", "%02d.jsonl"
	if harness == "codex" {
		dir, pattern = ".codex/sessions", "rollout-10%02d-00000000-0000-0000-0000-0000000000%02[1]d.jsonl"
	}
	dir = filepath.Join(s.home, dir)
	require.NoError(t, os.MkdirAll(dir, 0o700))
	path := func(i int) string { return filepath.Join(dir, fmt.Sprintf(pattern, i)) }
	for i, line := range lines {
		require.NoError(t, os.WriteFile(path(i), fmt.Appendf(nil, "{\"text\":%q}\n", line), 0o600))
	}
	s.run(t, "", "scrub", harness, "--offline")
	out := make([]string, 0, len(lines))
	for i := range lines {
		data, err := os.ReadFile(path(i))
		require.NoError(t, err)
		var record struct{ Text string }
		require.NoError(t, json.Unmarshal(data, &record))
		out = append(out, record.Text)
	}
	if s.binary == os.Getenv("IGY_CANDIDATE") {
		if changes := s.run(t, "", "scrub", harness, "--offline"); changes != "" {
			t.Errorf("second scrub changed files: %s", changes)
		}
	}
	return out
}

func proxyCorpus(t *testing.T, s sandbox, mode, route string, lines []string, passes int, forbidden ...string) [][]string {
	t.Helper()
	wire := make(chan []byte, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err != nil || r.URL.Path != route {
			t.Errorf("record %s: %v", r.URL.Path, err)
		}
		wire <- data
		w.Header().Set("Content-Type", "application/json")
		if _, writeErr := fmt.Fprint(w, `{}`); writeErr != nil {
			t.Error(writeErr)
		}
	}))
	defer up.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := l.Addr().String()
	require.NoError(t, l.Close())
	cfg := fmt.Sprintf("[proxy]\nlisten=%q\nanthropic_base_url=%q\nopenai_base_url=%q\n", addr, up.URL, up.URL)
	require.NoError(t, os.WriteFile(filepath.Join(s.vault, "config.toml"), []byte(cfg), 0o600))
	cmd := s.command(ctx, "proxy", "--mode", mode)
	require.NoError(t, cmd.Start())
	defer func() {
		signalErr := cmd.Process.Signal(os.Interrupt)
		require.NoError(t, cmd.Wait())
		require.NoError(t, signalErr)
	}()
	waitForProxy(ctx, t, addr)
	field := "messages"
	if route == "/v1/responses" {
		field = "input"
	}
	messages := make([]map[string]string, 0, len(lines))
	for _, line := range lines {
		messages = append(messages, map[string]string{"role": "user", "content": line})
	}
	data, err := json.Marshal(map[string]any{field: messages, "model": "local", "max_tokens": 77})
	require.NoError(t, err)
	results := make([][]string, passes)
	for pass := range passes {
		results[pass] = postCorpus(t, ctx, up.Client(), "http://"+addr+route, field, data, wire, forbidden)
	}
	return results
}

func postCorpus(t *testing.T, ctx context.Context, client *http.Client, url, field string, data []byte,
	wire <-chan []byte, forbidden []string,
) []string {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, "POST", url, strings.NewReader(string(data)))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	res, err := client.Do(req)
	require.NoError(t, err)
	require.NoError(t, res.Body.Close())
	require.Equal(t, http.StatusOK, res.StatusCode)
	require.Len(t, wire, 1)
	var body map[string]json.RawMessage
	raw := <-wire
	for _, value := range forbidden {
		require.NotContains(t, string(raw), value)
	}
	require.NoError(t, json.Unmarshal(raw, &body))
	var messages []map[string]string
	require.NoError(t, json.Unmarshal(body[field], &messages))
	var out []string
	for _, m := range messages {
		if m["role"] == "user" {
			line, _, _ := strings.Cut(m["content"], "\n")
			out = append(out, line)
		}
	}
	return out
}
