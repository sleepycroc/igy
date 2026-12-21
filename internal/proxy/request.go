package proxy

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/token"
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
}

// Reject duplicate decoded names before converting any object to a map.
// Strings containing tool output are data, not request structure.
func decodeRequest(r io.Reader) (any, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBody+1))
	if err != nil || len(data) > maxBody || !jsontext.Value(data).IsValid() {
		return nil, errWire
	}
	return decode(bytes.NewReader(data))
}

func (x *exchange) request(ctx context.Context, r *http.Request) ([]byte, error) {
	raw, err := decodeRequest(r.Body)
	if err != nil || (x.known() && obj(raw) == nil) {
		return nil, errWire
	}
	x.saved, err = x.savedMatcher(ctx)
	if err != nil {
		return nil, err
	}
	body := obj(raw)
	if !x.known() {
		scan := textMask{numbers: x.saved, scan: func(s engine.ModelText) ([]engine.Edit, error) {
			m, e := x.engine.MaskDecoded(ctx, "", s)
			return m.Edits, e
		}}
		masked, maskErr := walk(raw, x.saved, scan.text)
		if maskErr != nil {
			return nil, maskErr
		}
		return json.Marshal(masked)
	}
	h := history{
		exchange: x, seen: make(map[string]bool),
		calls: make(map[string][]string), injected: make(map[string]bool),
	}
	x.session = sessionID(r.Header, body)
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
	if err = h.maskContext(ctx, body); err != nil {
		return nil, err
	}
	switch text := input.(type) {
	case string:
		masked, maskErr := h.text(ctx, text)
		if maskErr != nil {
			return nil, maskErr
		}
		body[key] = appendLines(masked, h.lines)
	case []any, nil:
		body[key], err = h.messages(ctx, list(input))
		if err != nil {
			return nil, err
		}
	default:
		return nil, errWire
	}
	x.protocol(body)
	return json.Marshal(body)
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
func (h *history) text(ctx context.Context, s string) (string, error) {
	// Identical decoded fragments can have different raw spellings.
	// Cache decoded offsets only, and never share them across results.
	scanned := make(map[engine.ModelText][]engine.Edit)
	shown := make(map[string]bool)
	mask := func(input engine.ModelText) ([]engine.Edit, error) {
		if safe, ok := scanned[input]; ok {
			return safe, nil
		}
		safe, err := h.maskDecoded(ctx, input, shown)
		if err == nil {
			scanned[input] = safe
		}
		return safe, err
	}
	scan := textMask{numbers: h.saved, scan: mask}
	return scan.text(s)
}

func (h *history) maskDecoded(
	ctx context.Context, input engine.ModelText, shown map[string]bool,
) ([]engine.Edit, error) {
	m, err := h.engine.MaskDecoded(ctx, "", input)
	if err != nil {
		return nil, err
	}
	info, err := h.engine.Annotate(ctx, "", m.Text)
	if err != nil {
		return nil, err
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
		m, err = h.engine.MaskDecoded(ctx, h.session, input)
		if err != nil {
			return nil, err
		}
	}
	if h.session != "" && len(info) > 0 {
		info, err = h.engine.Annotate(ctx, h.session, m.Text)
		if err != nil {
			return nil, err
		}
	}
	h.showNotices(append(m.Notices, info...), shown)
	return m.Edits, nil
}

func (h *history) showNotices(lines []string, shown map[string]bool) {
	for _, line := range lines {
		if !shown[line] || strings.HasPrefix(line, "[igy] blocked:") {
			h.visible = append(h.visible, line)
			shown[line] = true
		}
	}
}

// Only saved literals opt a number into text masking. Keep the original
// lexeme otherwise, even if it resembles a new card.
func (m *matcher) maskNumber(n json.Number, visit func(string) (string, error)) (any, error) {
	raw := string(n)
	if m == nil || !m.matches(raw) {
		return n, nil
	}
	safe, err := visit(raw)
	if err != nil {
		return nil, err
	}
	if safe == raw {
		return nil, errWire
	}
	return safe, nil
}

// Member names can contain user data too. Never overwrite a different
// member when two names would map to the same handle.
func walk(v any, numbers *matcher, visit func(string) (string, error)) (any, error) {
	var err error
	switch t := v.(type) {
	case string:
		return visit(t)
	case json.Number:
		return numbers.maskNumber(t, visit)
	case []any:
		for i, item := range t {
			t[i], err = walk(item, numbers, visit)
			if err != nil {
				return nil, err
			}
		}
	case object:
		for _, k := range slices.Sorted(maps.Keys(t)) {
			key, keyErr := visit(k)
			if keyErr != nil {
				return nil, keyErr
			}
			value, valueErr := walk(t[k], numbers, visit)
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
