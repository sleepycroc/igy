package proxy

import (
	"context"
	"encoding/json"
	"strconv"
)

// A client call may insert a notice before its own position until its
// verdict is known. Do not publish indexes above that position yet. Events
// within one item retain their original order, including argument fragments.
func (s *stream) orderOutput(ctx context.Context, m object) error {
	if m["output_index"] == nil {
		return s.responseFrame(ctx, m)
	}
	n, ok := m["output_index"].(json.Number)
	if !ok {
		return errWire
	}
	i, err := strconv.Atoi(n.String())
	if err != nil || i < 0 {
		return errWire
	}
	if i < s.nextOutput {
		// Already classified non-call items can continue streaming.
		if s.done[n.String()] != nil || s.clientCall(obj(m["item"])) {
			return errWire
		}
		return s.responseFrame(ctx, m)
	}
	if i > s.nextOutput {
		s.waiting[i] = append(s.waiting[i], m)
		s.resequence = true
		return nil
	}
	if err = s.dispatchOutput(ctx, i, m); err != nil {
		return err
	}
	for len(s.waiting[s.nextOutput]) > 0 {
		if err = s.flushOutput(ctx, s.nextOutput); err != nil {
			return err
		}
	}
	return nil
}

func (s *stream) flushOutput(ctx context.Context, i int) error {
	frames := s.waiting[i]
	delete(s.waiting, i)
	for _, frame := range frames {
		if err := s.dispatchOutput(ctx, i, frame); err != nil {
			return err
		}
	}
	return nil
}

func (s *stream) dispatchOutput(ctx context.Context, i int, m object) error {
	kind := m["type"]
	fixed := kind == "response.output_item.done" ||
		kind == "response.output_item.added" && !s.clientCall(obj(m["item"]))
	if err := s.responseFrame(ctx, m); err != nil {
		return err
	}
	if fixed {
		s.nextOutput = i + 1
	}
	return nil
}
