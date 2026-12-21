package proxy

import (
	"fmt"
	"maps"
	"strconv"
)

// Call buffers always use provider indexes. Translate only on output,
// including synthetic deltas, and replay the same insertions in snapshots.
type insertion struct {
	item   object
	before int
}

func (s *stream) shiftIndex(m object) error {
	field := "output_index"
	if s.path == messages {
		field = "index"
	}
	if m[field] == nil {
		return nil
	}
	idx, err := strconv.Atoi(fmt.Sprint(m[field]))
	if err != nil || idx < 0 {
		return errWire
	}
	shifted := idx
	for _, added := range s.inserted {
		if added.before <= idx {
			shifted++
		}
	}
	m[field] = shifted
	return nil
}

func (s *stream) insertNotices(idx any) error {
	line := s.takeNotices()
	if line == "" {
		return nil
	}
	before, err := strconv.Atoi(fmt.Sprint(idx))
	if err != nil || before < 0 {
		return errWire
	}
	added := insertion{before: before}
	switch s.path {
	case messages:
		err = s.emitText(idx, line)
	case responses:
		added.item = assistant("msg_igy_notice_"+strconv.Itoa(len(s.inserted)), line)
		err = s.emitItem(idx, added.item)
	}
	if err != nil {
		return err
	}
	s.inserted = append(s.inserted, added)
	return nil
}

func (s *stream) withNotices(out []any) []any {
	if len(s.inserted) == 0 {
		return out
	}
	result := make([]any, 0, len(out)+len(s.inserted))
	for i := 0; i <= len(out); i++ {
		for _, added := range s.inserted {
			if added.before == i {
				result = append(result, added.item)
			}
		}
		if i < len(out) {
			result = append(result, out[i])
		}
	}
	return result
}

// A Chat choice is an alternative answer, not a content-block position.
// Send a leading delta on the same choice, never an extra alternative.
func (s *stream) chatNotices(chunk, choice object) error {
	line := s.takeNotices()
	if line == "" {
		return nil
	}
	before := maps.Clone(chunk)
	delete(before, "usage")
	delta := object{"content": line + "\n"}
	if d := obj(choice["delta"]); d["role"] != nil {
		delta["role"] = d["role"]
		delete(d, "role")
	}
	before["choices"] = []any{object{"index": choice["index"], "delta": delta, "finish_reason": nil}}
	return s.send(before)
}
