// Package proxy masks model traffic and checks complete tool calls at the
// local harness boundary. Request and stream state never cross connections.
package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/sleepycroc/igy/internal/config"
	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/vault"
)

// Mode selects the sole owner of restoration.
type Mode string

const (
	// Restore checks calls before the harness receives them.
	Restore Mode = "restore"
	// MaskOnly leaves execution to a pre-tool hook.
	MaskOnly  Mode = "mask-only"
	messages       = "/v1/messages"
	chat           = "/v1/chat/completions"
	responses      = "/v1/responses"
	maxBody        = 64 << 20
)

var errWire = errors.New("invalid provider payload")

type handler struct {
	engine    *engine.Engine
	vault     *vault.Vault
	transport *http.Transport
	mode      Mode
	cfg       config.Proxy
}

// New creates a handler for the configured upstream roots. The caller owns the vault.
func New(cfg config.Config, v *vault.Vault, mode Mode) (http.Handler, error) {
	if mode != Restore && mode != MaskOnly {
		return nil, errors.New("proxy mode must be restore or mask-only")
	}
	e, err := engine.New(cfg, v)
	if err != nil {
		return nil, err
	}
	return &handler{e, v, &http.Transport{
		MaxConnsPerHost: 32, MaxIdleConnsPerHost: 8, IdleConnTimeout: time.Minute,
		TLSHandshakeTimeout: 15 * time.Second, ResponseHeaderTimeout: 5 * time.Minute, ForceAttemptHTTP2: true,
	}, mode, cfg.Proxy}, nil
}

type exchange struct {
	*handler
	// vault and engine are the handler's, except while the request is
	// masked: then both work through one staged vault.
	vault       *vault.Vault
	engine      *engine.Engine
	saved       *matcher
	numbers     *numberIndex
	deferMember func()
	path        string
	session     engine.Session
	visible     []string
	hostedShell bool
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Minute)
	defer cancel()
	path := strings.TrimSuffix(r.URL.Path, "/")
	x := &exchange{handler: h, vault: h.vault, engine: h.engine, path: path}
	out := r.Clone(ctx)
	base := h.cfg.OpenAIBaseURL
	if path == messages || path == messages+"/count_tokens" ||
		(path != chat && path != responses && r.Header.Get("Anthropic-Version") != "") {
		base = h.cfg.AnthropicBaseURL
	}
	base.Path = strings.TrimSuffix(base.Path, "/") + r.URL.Path
	base.RawPath = ""
	base.RawQuery = r.URL.RawQuery
	out.URL = &base
	out.Host = base.Host
	out.RequestURI = ""
	out.Header = safeHeaders(r.Header)
	out.Header.Del("Accept-Encoding")
	out.Header.Del("X-Igy-Session")
	out.Trailer = nil
	if r.Method == http.MethodPost || x.known() {
		data, err := x.staged(ctx, r)
		if err != nil {
			message := "[igy] blocked: cannot mask request. Check JSON and vault access."
			var control *controlError
			if errors.As(err, &control) {
				message = "[igy] blocked: cannot mask request. Field " + control.field +
					" holds a saved value; remove it and retry."
			}
			http.Error(w, message, http.StatusBadRequest)
			return
		}
		out.Body = io.NopCloser(bytes.NewReader(data))
		out.ContentLength = int64(len(data))
		out.TransferEncoding = nil
	}
	res, err := h.transport.RoundTrip(out)
	if err != nil {
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return
	}
	defer func() {
		if closeErr := res.Body.Close(); closeErr != nil {
			cancel()
		}
	}()
	x.reply(ctx, w, res)
}

// staged reads the whole request, then masks it through a staged vault that
// holds no lock while it works, and commits the staged writes only when the
// request will be forwarded: a refused request leaves the vault as it was,
// with nothing registered and no notice claimed. If another process changed
// what the staged writes depend on, the request is masked again.
func (x *exchange) staged(ctx context.Context, r *http.Request) ([]byte, error) {
	data, err := readRequest(r.Body)
	if err != nil {
		return nil, err
	}
	for range maskAttempts {
		v := x.handler.vault.Staged()
		attempt, masked, maskErr := x.maskRequest(ctx, v, r.Header, data)
		if maskErr != nil {
			return nil, maskErr
		}
		err = v.Commit(ctx)
		if !errors.Is(err, vault.ErrConflict) {
			*x = *attempt
			x.vault, x.engine = x.handler.vault, x.handler.engine
			return masked, err
		}
	}
	return nil, err
}

const maskAttempts = 3

// Run the same request walker for every pass, including decoded strings
// and tool arguments. An original in the last message owns its spelling
// even in the first. Each rendering has fresh matchers and notice order.
func (x *exchange) maskRequest(ctx context.Context, v *vault.Vault, header http.Header, data []byte) (
	*exchange, []byte, error,
) {
	scan := x.handler.engine.With(v)
	pending := false
	deferContext := func() { pending = true }
	first := &exchange{
		handler: x.handler, vault: v, engine: scan.Originals(deferContext), path: x.path, deferMember: deferContext,
	}
	masked, err := first.request(ctx, header, data)
	if err != nil || !pending && v.StagedRevision() == 0 {
		return first, masked, err
	}
	render := func() (*exchange, []byte, error) {
		v.ResetStagedNotices()
		next := &exchange{handler: x.handler, vault: v, engine: scan, path: x.path}
		body, renderErr := next.request(ctx, header, data)
		return next, body, renderErr
	}
	revision := v.StagedRevision()
	next, masked, err := render()
	if err != nil || !pending || v.StagedRevision() == revision {
		return next, masked, err
	}
	// Context added a registration that may affect an earlier field.
	return render()
}

func (x *exchange) known() bool {
	return x.path == messages || x.path == chat || x.path == responses
}

func safeHeaders(in http.Header) http.Header {
	h := in.Clone()
	for _, v := range in.Values("Connection") {
		for key := range strings.SplitSeq(v, ",") {
			h.Del(strings.TrimSpace(key))
		}
	}
	for _, k := range []string{
		"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
		"Proxy-Connection", "Te", "Trailer", "Transfer-Encoding", "Upgrade", "Content-Length",
	} {
		h.Del(k)
	}
	return h
}

func (x *exchange) reply(ctx context.Context, w http.ResponseWriter, r *http.Response) {
	for k, values := range safeHeaders(r.Header) {
		w.Header()[k] = values
	}
	if !x.known() || r.StatusCode < 200 || r.StatusCode >= 300 {
		w.WriteHeader(r.StatusCode)
		if _, err := io.Copy(w, r.Body); err != nil {
			return
		}
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if strings.HasPrefix(r.Header.Get("Content-Type"), "text/event-stream") {
		if err := x.stream(ctx, w, r.Body); err != nil {
			const failure = "event: error\ndata: {\"error\":\"[igy] blocked: retry stream\"}\n\n"
			if _, writeErr := io.WriteString(w, failure); writeErr != nil {
				return
			}
		}
		return
	}
	data, err := decode(r.Body)
	body := obj(data)
	if err != nil || body == nil {
		http.Error(w, "invalid upstream response", http.StatusBadGateway)
		return
	}
	x.response(ctx, body)
	if err = json.NewEncoder(w).Encode(body); err != nil {
		return
	}
}

// Keep unknown provider extensions and exact integer values while transforming
// only the fields that need protocol-specific handling.
type object = map[string]any

func obj(v any) object {
	if m, ok := v.(object); ok {
		return m
	}
	return nil
}

func str(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func list(v any) []any {
	if a, ok := v.([]any); ok {
		return a
	}
	return nil
}

func decode(r io.Reader) (any, error) {
	reader := &io.LimitedReader{R: r, N: maxBody + 1}
	d := json.NewDecoder(reader)
	d.UseNumber()
	var v any
	if d.Decode(&v) != nil || !errors.Is(d.Decode(new(any)), io.EOF) || reader.N == 0 {
		return nil, errWire
	}
	return v, nil
}
