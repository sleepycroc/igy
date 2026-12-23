package proxy

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

func sessionID(h http.Header, body object) engine.Session {
	var claude struct {
		Session string `json:"session_id"`
	}
	if id := str(obj(body["metadata"])["user_id"]); id != "" {
		if json.Unmarshal([]byte(id), &claude) != nil {
			claude.Session = ""
		}
	}
	client := obj(body["client_metadata"])
	return engine.Session(cmp.Or(h.Get("X-Igy-Session"), h.Get("X-Claude-Code-Session-Id"),
		h.Get("Session-Id"), claude.Session, str(client["session_id"]), str(client["session-id"])))
}

type history struct {
	*exchange
	seen     map[string]bool
	injected map[string]bool
	calls    map[string][]string
	lines    []string
	appends  []func()
	// Responses can insert whole notice messages between caller entries.
	withNotices []any
}

// readRequest reads the whole body before any masking starts, so no vault
// work waits on the client.
func readRequest(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBody+1))
	if err != nil || len(data) > maxBody || !jsontext.Value(data).IsValid() {
		return nil, errWire
	}
	return data, nil
}

// Reject duplicate decoded names before converting any object to a map.
// Strings containing tool output are data, not request structure.
func (x *exchange) request(ctx context.Context, header http.Header, data []byte) ([]byte, error) {
	raw, err := decode(bytes.NewReader(data))
	if err != nil || (x.known() && obj(raw) == nil) {
		return nil, errWire
	}
	x.engine, err = x.engine.ForRequest(ctx, raw, data)
	if err != nil {
		return nil, err
	}
	x.numbers, err = x.numberIndex(ctx)
	if err != nil {
		return nil, err
	}
	body := obj(raw)
	if !x.known() {
		return x.unknown(ctx, raw)
	}
	h := history{
		exchange: x, seen: make(map[string]bool),
		calls: make(map[string][]string), injected: make(map[string]bool),
	}
	x.session = sessionID(header, body)
	key := "messages"
	if x.path == responses {
		key = "input"
		for _, rawTool := range list(body["tools"]) {
			if t := obj(rawTool); t["type"] == "shell" {
				x.hostedShell = containerShell(t)
			}
		}
	}
	input := body[key]
	delete(body, key)
	wrapControls(body)
	if err = h.mask(ctx, body, false); err != nil {
		return nil, err
	}
	switch text := input.(type) {
	case string:
		masked, maskErr := h.text(ctx, text, false)
		if maskErr != nil {
			return nil, maskErr
		}
		body[key] = masked
		h.appendNotices(body, key, h.lines)
	case []any, nil:
		body[key], err = h.messages(ctx, list(input))
		if err != nil {
			return nil, err
		}
	default:
		return nil, errWire
	}
	return h.finish(body, key)
}

// Only the caller's masked payload is subject to the final spelling
// check. Do not try to recognize generated notices by their text.
func (h *history) finish(body object, key string) ([]byte, error) {
	if _, err := h.numbers.numberPass(body); err != nil {
		return nil, err
	}
	if err := h.engine.CheckRequest(body); err != nil {
		return nil, err
	}
	h.flushNotices()
	if h.withNotices != nil {
		body[key] = h.withNotices
	}
	h.protocol(body)
	return json.Marshal(body)
}

// An unknown endpoint has no message structure: mask every value.
func (x *exchange) unknown(ctx context.Context, raw any) ([]byte, error) {
	if body := obj(raw); body != nil {
		wrapControls(body)
	}
	mask := func(s string, numbers []vault.Span) (string, error) {
		m, err := x.engine.MaskOutside(ctx, "", engine.ModelBound, s, numbers)
		return m.Text, err
	}
	scan := textMask{
		scan:    func(s string) (string, error) { return x.escaped(ctx, s, mask) },
		detects: func(texts []string) (bool, error) { return x.engine.Detects(ctx, texts) },
		saved:   x.numbers.isSaved,
	}
	value := func(s string) (string, error) { return scan.documentStrings(x.numbers, s) }
	masked, err := walk(raw, value, scan.text)
	if err != nil {
		return nil, err
	}
	if masked, err = x.numbers.numberPass(masked); err != nil {
		return nil, err
	}
	if err = x.engine.CheckRequest(masked); err != nil {
		return nil, err
	}
	return json.Marshal(masked)
}

func (x *exchange) protocol(body object) {
	const line = engine.ProtocolLine
	switch x.path {
	case messages:
		if blocks := list(body["system"]); blocks != nil {
			body["system"] = append([]any{textBlock(line)}, blocks...)
		} else {
			body["system"] = prefix(line, str(body["system"]))
		}
	case responses:
		body["instructions"] = prefix(line, str(body["instructions"]))
	case chat:
		system := object{"role": "system", "content": line}
		body["messages"] = append([]any{system}, list(body["messages"])...)
	}
}

func prefix(line, text string) string {
	if text == "" {
		return line
	}
	return line + "\n" + text
}

// Session claims govern only the human channel. Replay the model channel
// from the ordered history even after a previous request claimed the notice.
func (h *history) text(ctx context.Context, s string, result bool) (string, error) {
	return h.textMask(ctx, result).documentStrings(h.numbers, s)
}

// Member names take the text path as they are, never the number layer.
func (h *history) name(ctx context.Context, s string, result bool) (string, error) {
	return h.textMask(ctx, result).text(s)
}

func (h *history) textMask(ctx context.Context, result bool) textMask {
	// Raw, decoded and rewritten representations belong to one text, not
	// separate user-visible events. Never share this cache across results.
	scanned := make(map[string]string)
	shown := make(map[string]bool)
	mask := func(raw string, numbers []vault.Span) (string, error) {
		key := fmt.Sprint(raw, numbers)
		if safe, ok := scanned[key]; ok {
			return safe, nil
		}
		safe, err := h.maskRaw(ctx, raw, numbers, shown)
		if err == nil {
			scanned[key] = safe
		}
		return safe, err
	}
	return textMask{
		result:  result,
		scan:    func(raw string) (string, error) { return h.escaped(ctx, raw, mask) },
		detects: func(texts []string) (bool, error) { return h.engine.Detects(ctx, texts) },
		saved:   h.numbers.isSaved,
	}
}

func (h *history) maskRaw(ctx context.Context, s string, numbers []vault.Span, shown map[string]bool) (string, error) {
	m, err := h.engine.MaskOutside(ctx, "", engine.ModelBound, s, numbers)
	if err != nil {
		return "", err
	}
	info, err := h.engine.Annotate(ctx, "", m.Text)
	if err != nil {
		return "", err
	}
	for _, line := range append(m.Notices, info...) {
		key := line
		if spans := token.Scan(line); len(spans) > 0 {
			key = line[:strings.Index(line, ":")] + line[spans[0].Start:spans[0].End]
		}
		if !h.seen[key] || strings.HasPrefix(line, "[igy] blocked:") {
			h.seen[key] = true
			h.lines = append(h.lines, line)
		}
	}
	if h.session != "" && len(m.Notices) > 0 {
		m, err = h.engine.MaskOutside(ctx, h.session, engine.ModelBound, s, numbers)
		if err != nil {
			return "", err
		}
	}
	if h.session != "" && len(info) > 0 {
		info, err = h.engine.Annotate(ctx, h.session, m.Text)
		if err != nil {
			return "", err
		}
	}
	h.showNotices(append(m.Notices, info...), shown)
	return m.Text, nil
}

func (h *history) showNotices(lines []string, shown map[string]bool) {
	for _, line := range lines {
		if !shown[line] || strings.HasPrefix(line, "[igy] blocked:") {
			h.visible = append(h.visible, line)
			shown[line] = true
		}
	}
}

// Member names can contain user data too. Never overwrite a different
// member when two names would map to the same handle. Numbers are left
// as they are; they are matched after all strings (numberPass).
func walk(v any, visit, name func(string) (string, error)) (any, error) {
	var err error
	switch t := v.(type) {
	case string:
		return visit(t)
	case []any:
		for i, item := range t {
			t[i], err = walk(item, visit, name)
			if err != nil {
				return nil, err
			}
		}
	case object:
		for _, k := range slices.Sorted(maps.Keys(t)) {
			key, keyErr := name(k)
			if keyErr != nil {
				return nil, keyErr
			}
			value, valueErr := walk(t[k], visit, name)
			if valueErr != nil {
				return nil, valueErr
			}
			if key != k {
				if _, exists := t[key]; exists {
					return nil, errWire
				}
				delete(t, k)
			}
			t[key] = value
		}
	}
	return v, nil
}
