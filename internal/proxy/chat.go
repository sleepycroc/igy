package proxy

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
)

func (s *stream) chatChunk(ctx context.Context, m object) error {
	for _, v := range list(m["choices"]) {
		c := obj(v)
		if c == nil {
			return errWire
		}
		key := fmt.Sprint(c["index"])
		d := obj(c["delta"])
		if d == nil {
			d = object{}
			c["delta"] = d
		}
		if text, ok := d["content"].(string); ok {
			d["content"] = s.delta(ctx, key, text)
		}
		if s.mode == Restore {
			if err := s.collect(key, d); err != nil {
				return err
			}
		}
		if c["finish_reason"] == nil {
			if str(d["content"]) != "" {
				s.prose[key] = true
			}
			continue
		}
		s.finishChat(ctx, c, key)
		if len(d) > 0 {
			chunk := maps.Clone(m)
			chunk["choices"] = []any{object{"index": c["index"], "delta": d, "finish_reason": nil}}
			if err := s.send(chunk); err != nil {
				return err
			}
			c["delta"] = object{}
		}
	}
	return s.send(m)
}

func (s *stream) collect(key string, d object) error {
	if fn := obj(d["function_call"]); fn != nil {
		s.merge(key, -1, object{"function": fn})
		delete(d, "function_call")
	}
	for i, v := range list(d["tool_calls"]) {
		call := obj(v)
		if call == nil {
			return errWire
		}
		if raw, exists := call["index"]; exists {
			n, err := strconv.Atoi(fmt.Sprint(raw))
			if err != nil || n < 0 {
				return errWire
			}
			i = n
		}
		s.merge(key, i, call)
	}
	delete(d, "tool_calls")
	return nil
}

func (s *stream) merge(key string, i int, part object) {
	if s.chats[key] == nil {
		s.chats[key] = make(map[int]object)
	}
	call := s.chats[key][i]
	if call == nil {
		call = object{}
		s.chats[key][i] = call
	}
	for k, v := range part {
		if k != "function" && k != "custom" {
			call[k] = v
			continue
		}
		fn := obj(call[k])
		if fn == nil {
			fn = object{}
			call[k] = fn
		}
		for field, fragment := range obj(v) {
			fn[field] = str(fn[field]) + str(fragment)
		}
	}
}

func (s *stream) finishChat(ctx context.Context, c object, key string) {
	d := obj(c["delta"])
	text := str(d["content"]) + s.tail(ctx, key)
	delete(d, "content")
	if s.mode == Restore {
		s.finishCalls(ctx, c, key)
	} else if len(s.visible) > 0 {
		d["content"] = appendLines("", s.visible)
		s.visible = nil
	}
	// Clients concatenate delta.content without delimiters. Keep the notice
	// on its own line even when the finish delta itself contains no prose.
	notices := str(d["content"])
	if notices != "" && (text != "" || s.prose[key]) {
		notices = "\n" + notices
	}
	if text != "" || notices != "" {
		d["content"] = text + notices
	}
	delete(s.prose, key)
}

func (s *stream) finishCalls(ctx context.Context, c object, key string) {
	d := obj(c["delta"])
	calls := s.chats[key]
	delete(s.chats, key)
	var complete []any
	for _, i := range slices.Sorted(maps.Keys(calls)) {
		if i < 0 {
			d["function_call"] = calls[i]["function"]
			continue
		}
		complete = append(complete, calls[i])
	}
	if len(complete) > 0 {
		d["tool_calls"] = complete
	}
	s.chatMessage(ctx, c, d)
	for i, v := range list(d["tool_calls"]) {
		obj(v)["index"] = i
	}
}
