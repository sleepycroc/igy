package proxy

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

type stream struct {
	*exchange
	trailing   *messageCall
	w          http.ResponseWriter
	text       map[string]string
	prose      map[string]bool
	blocks     map[string]object
	chats      map[string]map[int]object
	done       map[string]object
	waiting    map[int][]object
	inserted   []insertion
	next       int
	nextOutput int
	sequence   int64
	allowed    bool
	resequence bool
}

func (x *exchange) stream(ctx context.Context, w http.ResponseWriter, r io.Reader) error {
	s := stream{
		exchange: x, w: w, text: make(map[string]string), blocks: make(map[string]object),
		prose: make(map[string]bool),
		chats: make(map[string]map[int]object), done: make(map[string]object),
		waiting: make(map[int][]object),
	}
	scan := bufio.NewScanner(io.LimitReader(r, maxBody))
	scan.Buffer(nil, maxBody)
	var data []string
	for scan.Scan() {
		line := scan.Text()
		switch {
		case strings.HasPrefix(line, "data:"):
			data = append(data, strings.TrimPrefix(line[5:], " "))
		case line == "" && len(data) > 0:
			payload := strings.Join(data, "\n")
			if payload == "[DONE]" {
				if len(s.chats) > 0 {
					return errWire
				}
				_, err := io.WriteString(w, "data: [DONE]\n\n")
				return err
			}
			if err := s.event(ctx, payload); err != nil {
				return err
			}
			data = nil
		}
	}
	if s.trailing != nil || len(s.blocks) > 0 || len(s.chats) > 0 || len(s.waiting) > 0 || len(data) > 0 {
		return errWire
	}
	return scan.Err()
}

func (s *stream) event(ctx context.Context, data string) error {
	v, err := decode(strings.NewReader(data))
	m := obj(v)
	if err != nil || m == nil {
		return errWire
	}
	switch s.path {
	case messages:
		return s.anthropic(ctx, m)
	case chat:
		return s.chatChunk(ctx, m)
	case responses:
		return s.responsesEvent(ctx, m)
	}
	return errWire
}

func (s *stream) send(m object) error {
	if len(s.inserted) > 0 {
		if err := s.shiftIndex(m); err != nil {
			return err
		}
	}
	event := ""
	if kind := str(m["type"]); kind != "" && s.path != chat {
		if strings.ContainsAny(kind, "\r\n") {
			return errWire
		}
		event = "event: " + kind + "\n"
	}
	if s.path == responses {
		s.numberEvent(m)
	}
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if _, err = fmt.Fprintf(s.w, "%sdata: %s\n\n", event, data); err != nil {
		return err
	}
	return http.NewResponseController(s.w).Flush()
}

// Keep provider sequence numbers until the first synthetic event. From
// there on the output stream has its own number of events.
func (s *stream) numberEvent(m object) {
	if s.resequence {
		m["sequence_number"] = s.sequence
	} else if n, ok := m["sequence_number"].(json.Number); ok {
		if value, err := n.Int64(); err == nil {
			s.sequence = value
		}
	}
	s.sequence++
}

// Only an unfinished handle needs lookahead. Ordinary prose is flushed
// immediately, independently for every content block or choice.
func (s *stream) delta(ctx context.Context, key, fragment string) string {
	text := s.text[key] + fragment
	delete(s.text, key)
	if i := strings.LastIndex(text, "⟦"); i > strings.LastIndex(text, "⟧") {
		s.text[key] = text[i:]
		text = text[:i]
	}
	return s.display(ctx, text)
}

func (s *stream) tail(ctx context.Context, key string) string {
	text := s.text[key]
	delete(s.text, key)
	return s.display(ctx, text)
}
