package proxy

import (
	"context"
	"encoding/json"
	"strings"
)

const truncatedCall = "[igy] blocked: incomplete tool call. Retry the entire call with a larger token limit."

func (x *exchange) messagesResponse(ctx context.Context, body object) {
	blocks := list(body["content"])
	allowed := false
	for i, b := range blocks {
		m := obj(b)
		switch m["type"] {
		case "text":
			m["text"] = x.display(ctx, str(m["text"]))
		case "tool_use":
			if x.mode == Restore && i == len(blocks)-1 && body["stop_reason"] == "max_tokens" {
				blocks[i] = textBlock(truncatedCall)
				continue
			}
			line, ok := x.check(ctx, m)
			if !ok {
				blocks[i] = textBlock(line)
				continue
			}
			allowed = true
			x.notice(line)
		}
	}
	if !allowed && body["stop_reason"] == "tool_use" {
		body["stop_reason"] = "end_turn"
	}
	if line := x.takeNotices(); line != "" {
		body["content"] = append([]any{textBlock(line)}, blocks...)
	}
}

// A block stop ends the JSON fragments, not necessarily the generation.
// The next block confirms its predecessor; only the tail needs the stop reason.
type messageCall struct {
	block  object
	index  json.Number
	closed bool
}

func (s *stream) anthropic(ctx context.Context, m object) error {
	idx, hasIndex := m["index"].(json.Number)
	d := obj(m["delta"])
	switch m["type"] {
	case "content_block_start":
		if !hasIndex {
			return errWire
		}
		return s.startBlock(ctx, m, idx)
	case "content_block_delta":
		if call := s.trailing; call != nil {
			if call.closed || call.index != idx || d["type"] != "input_json_delta" {
				return errWire
			}
			call.block["input"] = str(call.block["input"]) + str(d["partial_json"])
			return nil
		}
		if d["type"] == "text_delta" {
			d["text"] = s.delta(ctx, idx.String(), str(d["text"]))
		}
	case "content_block_stop":
		return s.stopBlock(ctx, m, idx)
	case "message_delta":
		if reason := str(d["stop_reason"]); reason != "" {
			if err := s.release(ctx, reason != "max_tokens"); err != nil {
				return err
			}
			return s.finishMessage(m, d)
		}
	case "message_stop":
		if err := s.release(ctx, false); err != nil {
			return err
		}
	}
	return s.send(m)
}

func (s *stream) stopBlock(ctx context.Context, m object, idx json.Number) error {
	if call := s.trailing; call != nil {
		if call.index != idx || call.closed {
			return errWire
		}
		call.closed = true
		return nil
	}
	if tail := s.tail(ctx, idx.String()); tail != "" {
		if err := s.blockDelta(idx, object{"type": "text_delta", "text": tail}); err != nil {
			return err
		}
	}
	return s.send(m)
}

func (s *stream) startBlock(ctx context.Context, m object, idx json.Number) error {
	if err := s.release(ctx, true); err != nil {
		return err
	}
	if err := s.insertNotices(idx); err != nil {
		return err
	}
	b := obj(m["content_block"])
	s.next++
	switch b["type"] {
	case "tool_use":
		if s.mode == Restore {
			s.trailing = &messageCall{index: idx, block: b}
			return nil
		}
		s.allowed = true
	case "text":
		b["text"] = s.delta(ctx, idx.String(), str(b["text"]))
	}
	return s.send(m)
}

func (s *stream) release(ctx context.Context, confirmed bool) error {
	call := s.trailing
	if call == nil {
		return nil
	}
	s.trailing = nil
	if !confirmed || !call.closed {
		return s.emitText(call.index, truncatedCall)
	}
	return s.emitCall(ctx, call.index, call.block)
}

func (s *stream) finishMessage(m, d object) error {
	if err := s.insertNotices(s.next); err != nil {
		return err
	}
	if d["stop_reason"] == "tool_use" && !s.allowed {
		d["stop_reason"] = "end_turn"
	}
	return s.send(m)
}

func (s *stream) emitCall(ctx context.Context, idx any, call object) error {
	if raw, ok := call["input"].(string); ok {
		args, err := decode(strings.NewReader(raw))
		if err != nil {
			return s.emitText(idx, failed)
		}
		call["input"] = args
	}
	line, ok := s.check(ctx, call)
	if !ok {
		return s.emitText(idx, line)
	}
	data, err := json.Marshal(call["input"])
	if err != nil {
		return s.emitText(idx, failed)
	}
	call["input"] = object{}
	s.allowed = true
	s.notice(line)
	if err = s.insertNotices(idx); err != nil {
		return err
	}
	return s.emitBlock(idx, call, object{"type": "input_json_delta", "partial_json": string(data)})
}

func (s *stream) emitText(idx any, text string) error {
	return s.emitBlock(idx, textBlock(""), object{"type": "text_delta", "text": text})
}

func (s *stream) emitBlock(idx any, block, delta object) error {
	if err := s.send(object{"type": "content_block_start", "index": idx, "content_block": block}); err != nil {
		return err
	}
	if err := s.blockDelta(idx, delta); err != nil {
		return err
	}
	return s.send(object{"type": "content_block_stop", "index": idx})
}

func (s *stream) blockDelta(idx any, delta object) error {
	return s.send(object{"type": "content_block_delta", "index": idx, "delta": delta})
}
