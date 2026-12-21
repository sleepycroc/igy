//go:build e2e

package e2e_test

import (
	"bytes"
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
)

type provider struct {
	decode      func(*testing.T, []byte) ([]string, string)
	path, reply string
}

type tokens struct{ masked, returned string }

func proxy(t *testing.T, s sandbox) {
	handle := s.add(t)
	body := strings.TrimSuffix(handle, "⟧")
	check := "0"
	if strings.HasSuffix(body, check) {
		check = "1"
	}
	typo := body[:len(body)-1] + check + "⟧"

	for name, p := range map[string]provider{
		"anthropic": {
			messages,
			"/v1/messages",
			`{"role":"assistant","stop_reason":"tool_use","content":[{"type":"tool_use","id":"call1","name":"Bash","input":{"command":"echo %s"}}]}`,
		},
		"openai": {
			chat,
			"/v1/chat/completions",
			`{"choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","tool_calls":[{"id":"call1","type":"function","function":{"name":"Bash","arguments":"{\"command\":\"echo %s\"}"}}]}}]}`,
		},
	} {
		t.Run(name+"/restore", func(t *testing.T) {
			reply := p.exchange(t, s, tokens{handle, handle})
			commands, notices := p.decode(t, reply)
			require.Equal(t, []string{"echo " + fakeKey}, commands)
			require.NotContains(t, notices, fakeKey)
		})
		t.Run(name+"/bad-check", func(t *testing.T) {
			reply := p.exchange(t, s, tokens{handle, typo})
			commands, notices := p.decode(t, reply)
			require.Empty(t, commands)
			require.NotContains(t, string(reply), fakeKey)
			require.Contains(t, notices, "[igy] blocked:")
		})
	}
}

func (p provider) exchange(t *testing.T, s sandbox, pair tokens) []byte {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err != nil || r.URL.Path != p.path || bytes.Contains(data, []byte(fakeKey)) ||
			!bytes.Contains(data, []byte("use "+pair.masked)) {
			t.Errorf("expected masked user message at %s, got %s: %s (%v)", p.path, r.URL.Path, data, err)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Test-Upstream", p.path)
		if _, err = fmt.Fprintf(w, p.reply, pair.returned); err != nil {
			t.Error(err)
		}
	}))
	defer upstream.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	// The CLI requires a nonzero port and emits no startup line.
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := listener.Addr().String()
	cfg := fmt.Sprintf("[proxy]\nlisten=%q\nanthropic_base_url=%q\nopenai_base_url=%q\n", addr, upstream.URL, upstream.URL)
	require.NoError(t, listener.Close())
	require.NoError(t, os.WriteFile(filepath.Join(s.vault, "config.toml"), []byte(cfg), 0o600))
	cmd := s.command(ctx, "proxy")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	require.NoError(t, cmd.Start())
	defer func() {
		signalErr := cmd.Process.Signal(os.Interrupt)
		waitErr := cmd.Wait()
		require.NoError(t, waitErr, stderr.String())
		require.NoError(t, signalErr)
	}()
	waitForProxy(ctx, t, addr)

	request := `{"messages":[{"role":"user","content":"use ` + fakeKey + `"}]}`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+addr+p.path, strings.NewReader(request))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	res, err := upstream.Client().Do(req)
	require.NoError(t, err)
	data, readErr := io.ReadAll(res.Body)
	require.NoError(t, res.Body.Close())
	require.NoError(t, readErr)
	require.Equal(t, http.StatusOK, res.StatusCode, string(data))
	require.Equal(t, p.path, res.Header.Get("X-Test-Upstream"))
	return data
}

func waitForProxy(ctx context.Context, t *testing.T, addr string) {
	t.Helper()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		if err == nil {
			require.NoError(t, conn.Close())
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("proxy not ready at %s: %v", addr, err)
		case <-tick.C:
		}
	}
}

func messages(t *testing.T, data []byte) ([]string, string) {
	t.Helper()
	var response struct {
		Content []struct {
			Type, Text, Name string
			Input            struct{ Command string }
		}
	}
	require.NoError(t, json.Unmarshal(data, &response))
	var commands []string
	var notices string
	for _, block := range response.Content {
		switch block.Type {
		case "tool_use":
			require.Equal(t, "Bash", block.Name)
			commands = append(commands, block.Input.Command)
		case "text":
			notices += block.Text
		}
	}
	return commands, notices
}

func chat(t *testing.T, data []byte) ([]string, string) {
	t.Helper()
	var response struct {
		Choices []struct {
			Message struct {
				Content string
				Calls   []struct {
					Function struct{ Name, Arguments string }
				} `json:"tool_calls"`
			}
		}
	}
	require.NoError(t, json.Unmarshal(data, &response))
	require.Len(t, response.Choices, 1)
	message := response.Choices[0].Message
	commands := make([]string, len(message.Calls))
	for i, call := range message.Calls {
		require.Equal(t, "Bash", call.Function.Name)
		var args struct{ Command string }
		require.NoError(t, json.Unmarshal([]byte(call.Function.Arguments), &args))
		commands[i] = args.Command
	}
	return commands, message.Content
}
