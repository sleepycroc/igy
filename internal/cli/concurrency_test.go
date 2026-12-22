package cli

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/config"
	"github.com/sleepycroc/igy/internal/keystore"
	"github.com/sleepycroc/igy/internal/proxy"
	"github.com/sleepycroc/igy/internal/vault"
)

// gate is a random source that, once armed, stops the first read until it
// is released, so a test can hold the proxy in the middle of masking.
type gate struct {
	reached, release chan struct{}
	armed            atomic.Bool
}

func (g *gate) Read(p []byte) (int, error) {
	if g.armed.CompareAndSwap(true, false) {
		close(g.reached)
		<-g.release
	}
	return rand.Read(p)
}

// within runs one CLI command and fails if it does not finish in time.
func within(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	type result struct {
		err error
		out string
	}
	done := make(chan result, 1)
	go func() {
		root := NewRootCommand()
		root.SetArgs(args)
		root.SetIn(strings.NewReader(stdin))
		var out, diagnostic bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&diagnostic)
		err := root.ExecuteContext(t.Context())
		if err != nil {
			err = fmt.Errorf("%w: %s", err, diagnostic.String())
		}
		done <- result{err, strings.TrimSuffix(out.String(), "\n")}
	}()
	select {
	case r := <-done:
		require.NoError(t, r.err, args)
		return r.out
	case <-time.After(5 * time.Second):
		t.Fatalf("igy %v did not finish while the proxy was busy", args)
		return ""
	}
}

// Review 14 R14-3: while the proxy waits for a request body, and while it
// masks one, other igy processes on the same vault work as usual: the proxy
// holds no vault lock during either.
func TestCLIAndHooksRunWhileProxyRequestIsBusy(t *testing.T) {
	omoEnv(t)
	igy(t, "", "init")
	cfg, err := config.Load(t.Context())
	require.NoError(t, err)
	var key keystore.WrappingKey
	copy(key[:], bytes.Repeat([]byte{3}, len(key)))
	random := &gate{reached: make(chan struct{}), release: make(chan struct{})}
	v, err := (vault.Options{Random: random}).Open(t.Context(), cfg.Paths.VaultDB, key)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, v.Close()) })
	sent := make(chan string, 2)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, readErr := io.ReadAll(r.Body)
		if readErr != nil {
			t.Error(readErr)
		}
		sent <- string(data)
		if _, writeErr := io.WriteString(w, `{}`); writeErr != nil {
			t.Error(writeErr)
		}
	}))
	defer up.Close()
	base, err := url.Parse(up.URL)
	require.NoError(t, err)
	cfg.Proxy.AnthropicBaseURL = *base
	handler, err := proxy.New(cfg, v, proxy.MaskOnly)
	require.NoError(t, err)
	others := func(t *testing.T, phase string) {
		within(t, "fakeConcurrent"+phase+"Pw1\n", "add", "--type", "PW")
		require.Contains(t, within(t, "", "list"), "⟦PW:")
		require.Contains(t, within(t, omoSample(t, "input"), "hook", "omo", "input"), `"transform"`)
	}
	serve := func(body io.Reader) <-chan int {
		done := make(chan int, 1)
		go func() {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/messages", body))
			done <- rec.Code
		}()
		return done
	}
	finish := func(t *testing.T, done <-chan int, mail string) {
		select {
		case code := <-done:
			require.Equal(t, http.StatusOK, code)
		case <-time.After(10 * time.Second):
			t.Fatal("proxy request did not finish")
		}
		forwarded := <-sent
		require.NotContains(t, forwarded, mail)
		require.Contains(t, forwarded, "⟦EMAIL:")
	}
	request := func(mail string) string {
		return `{"model":"fake","max_tokens":8,"messages":[{"role":"user","content":"mail ` + mail + `"}]}`
	}

	t.Run("body", func(t *testing.T) {
		// The body is still arriving.
		const mail = "first-wait@example.invalid"
		reader, writer := io.Pipe()
		done := serve(reader)
		body := request(mail)
		_, writeErr := io.WriteString(writer, body[:20])
		require.NoError(t, writeErr)
		others(t, "Body")
		_, writeErr = io.WriteString(writer, body[20:])
		require.NoError(t, writeErr)
		require.NoError(t, writer.Close())
		finish(t, done, mail)
	})
	t.Run("masking", func(t *testing.T) {
		// The request is being masked: held while it generates a new handle.
		const mail = "second-wait@example.invalid"
		random.armed.Store(true)
		done := serve(strings.NewReader(request(mail)))
		select {
		case <-random.reached:
		case <-time.After(10 * time.Second):
			t.Fatal("proxy never reached masking")
		}
		others(t, "Masking")
		close(random.release)
		finish(t, done, mail)
	})
}
