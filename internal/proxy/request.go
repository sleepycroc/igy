package proxy

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/sleepycroc/igy/internal/detect"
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
	if _, err = x.numbers.numberPass(body); err != nil {
		return nil, err
	}
	h.flushNotices()
	x.protocol(body)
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
		observe: x.observe,
		replay: func(field engine.Field) (string, error) {
			m, err := x.engine.ReplayContext(ctx, "", field)
			return m.Text, err
		},
		scan:    func(s string) (string, error) { return x.escaped(ctx, s, fieldMask{scan: mask}) },
		detects: func(texts []string) (bool, error) { return x.engine.Detects(ctx, texts) },
		saved:   x.numbers.isSaved,
	}
	w := fieldWalker{
		value: func(s string, field detect.TextField) (string, error) { return scan.field(x.numbers, s, field) },
		name:  scan.text,
	}
	masked, err := w.walk(raw, detect.Protocol)
	if err != nil {
		return nil, err
	}
	if masked, err = x.numbers.numberPass(masked); err != nil {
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
	return h.textMask(ctx, result).field(h.numbers, s, detect.FreeText)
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
	modelStart, humanStart := len(h.lines), len(h.visible)
	mask := func(raw string, numbers []vault.Span) (string, error) {
		key := fmt.Sprint(raw, numbers)
		if safe, ok := scanned[key]; ok {
			return safe, nil
		}
		safe, err := h.maskResult(ctx, shown, func(session engine.Session) (engine.Result, error) {
			return h.engine.MaskOutside(ctx, session, engine.ModelBound, raw, numbers)
		})
		if err == nil {
			scanned[key] = safe
		}
		return safe, err
	}
	field := fieldMask{scan: mask, afterSplice: func() {
		modelStart, humanStart = len(h.lines), len(h.visible)
	}}
	return textMask{
		observe: h.observe,
		replay: func(input engine.Field) (string, error) {
			m, err := h.engine.ReplayContext(ctx, "", input)
			if err != nil || m.Text == input.Text {
				return input.Text, err
			}
			safe, err := h.maskResult(ctx, shown, func(session engine.Session) (engine.Result, error) {
				if session == "" {
					return m, nil
				}
				return h.engine.ReplayContext(ctx, session, input)
			})
			if err == nil {
				orderFieldNotices(safe, h.lines[modelStart:], h.visible[humanStart:])
			}
			return safe, err
		},
		result:  result,
		scan:    func(raw string) (string, error) { return h.escaped(ctx, raw, field) },
		detects: func(texts []string) (bool, error) { return h.engine.Detects(ctx, texts) },
		saved:   h.numbers.isSaved,
	}
}

func (h *history) maskResult(ctx context.Context, shown map[string]bool,
	mask func(engine.Session) (engine.Result, error),
) (string, error) {
	m, err := mask("")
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
		m, err = mask(h.session)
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
