package proxy

import (
	"cmp"
	"context"
	"encoding/json"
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

func (x *exchange) request(ctx context.Context, r *http.Request) ([]byte, error) {
	raw, err := decode(r.Body)
	if err != nil || (x.known() && obj(raw) == nil) {
		return nil, errWire
	}
	body := obj(raw)
	if !x.known() {
		masked, maskErr := walk(raw, func(s string) (string, error) {
			m, e := x.engine.Mask(ctx, "", engine.ModelBound, s)
			return m.Text, e
		})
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
	}
	input := body[key]
	delete(body, key)
	if err = h.mask(ctx, body); err != nil {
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
	m, err := h.engine.Mask(ctx, "", engine.ModelBound, s)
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
		m, err = h.engine.Mask(ctx, h.session, engine.ModelBound, s)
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
	h.visible = append(h.visible, m.Notices...)
	h.visible = append(h.visible, info...)
	return m.Text, nil
}

func (h *history) mask(ctx context.Context, m object) error {
	_, err := walk(m, func(s string) (string, error) { return h.text(ctx, s) })
	return err
}

// walk visits JSON string values, not schema keys. OpenAI encodes function
// arguments as a second JSON document; decode before matching escaped values.
func walk(v any, visit func(string) (string, error)) (any, error) {
	var err error
	switch t := v.(type) {
	case string:
		return visit(t)
	case []any:
		for i, item := range t {
			t[i], err = walk(item, visit)
			if err != nil {
				return nil, err
			}
		}
	case object:
		for _, k := range slices.Sorted(maps.Keys(t)) {
			if k == "arguments" && str(t[k]) != "" {
				t[k], err = arguments(str(t[k]), visit)
			} else {
				t[k], err = walk(t[k], visit)
			}
			if err != nil {
				return nil, err
			}
		}
	}
	return v, nil
}

func arguments(raw string, visit func(string) (string, error)) (string, error) {
	args, err := decode(strings.NewReader(raw))
	if err != nil || obj(args) == nil {
		return visit(raw)
	}
	if _, err = walk(args, visit); err != nil {
		return "", err
	}
	data, err := json.Marshal(args)
	return string(data), err
}
