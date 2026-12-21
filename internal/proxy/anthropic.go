package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

func (s *stream) anthropic(ctx context.Context, m object) error {
	idx := m["index"]
	key := fmt.Sprint(idx)
	block := s.blocks[key]
	d := obj(m["delta"])
	switch m["type"] {
	case "content_block_start":
		b := obj(m["content_block"])
		s.next++
		switch b["type"] {
		case "tool_use":
			if s.mode == Restore {
				s.blocks[key] = b
				return nil
			}
			s.allowed = true
		case "text":
			b["text"] = s.delta(ctx, key, str(b["text"]))
		}
	case "content_block_delta":
		if block != nil {
			if d["type"] != "input_json_delta" {
				return errWire
			}
			block["input"] = str(block["input"]) + str(d["partial_json"])
			return nil
		}
		if d["type"] == "text_delta" {
			d["text"] = s.delta(ctx, key, str(d["text"]))
		}
	case "content_block_stop":
		if block != nil {
			delete(s.blocks, key)
			return s.emitCall(ctx, idx, block)
		}
		if tail := s.tail(ctx, key); tail != "" {
			if err := s.blockDelta(idx, object{"type": "text_delta", "text": tail}); err != nil {
				return err
			}
		}
	case "message_delta":
		return s.finishMessage(m, d)
	}
	return s.send(m)
}

func (s *stream) finishMessage(m, d object) error {
	if len(s.blocks) != 0 {
		return errWire
	}
	if len(s.visible) > 0 {
		if err := s.emitText(s.next, strings.Join(s.visible, "\n")); err != nil {
			return err
		}
		s.visible = nil
		s.next++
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
