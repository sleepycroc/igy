package omo

import (
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"strings"

	"github.com/sleepycroc/igy/internal/adapter"
	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/exitcheck"
)

var errPayload = errors.New("invalid omo hook payload")

type envelope struct {
	Session engine.Session `json:"sessionId"`
	Event   struct {
		Type    string                     `json:"type"`
		Text    *string                    `json:"text"`
		Prompt  *string                    `json:"prompt"`
		Tool    string                     `json:"toolName"`
		CallID  string                     `json:"toolCallId"`
		Input   map[string]json.RawMessage `json:"input"`
		Content []json.RawMessage          `json:"content"`
	} `json:"event"`
}

func events() map[string]adapter.Event {
	return map[string]adapter.Event{
		"input": {Flow: adapter.RewritePrompt, Parse: parse("input", input), Block: handled},
		"before_agent_start": {
			Flow: adapter.ObservePrompt, Parse: parse("before_agent_start", start),
		},
		"before_provider_headers": {
			Flow: adapter.Metadata, Parse: parse("before_provider_headers", headers),
		},
		"tool_call":   {Flow: adapter.PreTool, Parse: parse("tool_call", call), Block: deny},
		"tool_result": {Flow: adapter.PostTool, Parse: parse("tool_result", result), Block: withhold},
	}
}

func parse(name string, build func(envelope) (adapter.Request, error)) func([]byte) (adapter.Request, error) {
	return func(raw []byte) (adapter.Request, error) {
		var p envelope
		if !jsontext.Value(raw).IsValid() || json.Unmarshal(raw, &p) != nil ||
			p.Event.Type != name || p.Session == "" || strings.ContainsAny(string(p.Session), "\r\n") {
			return adapter.Request{}, errPayload
		}
		return build(p)
	}
}

func input(p envelope) (adapter.Request, error) {
	if p.Event.Text == nil {
		return adapter.Request{}, errPayload
	}
	return adapter.Request{Session: p.Session, Text: *p.Event.Text, Encode: func(r adapter.Response) ([]byte, error) {
		return json.Marshal(map[string]string{"action": "transform", "text": *r.Replacement, "context": r.Context})
	}}, nil
}

// Some prompts arrive without an input event. Observe the final prompt for
// notices, but never send a modified version back as a second user message.
func start(p envelope) (adapter.Request, error) {
	if p.Event.Prompt == nil {
		return adapter.Request{}, errPayload
	}
	return adapter.Request{Session: p.Session, Text: *p.Event.Prompt, Encode: func(r adapter.Response) ([]byte, error) {
		return json.Marshal(map[string]string{"context": r.Context})
	}}, nil
}

func headers(p envelope) (adapter.Request, error) {
	return adapter.Request{Session: p.Session, Encode: func(adapter.Response) ([]byte, error) {
		return json.Marshal(map[string]engine.Session{"x-igy-session": p.Session})
	}}, nil
}

type decision struct {
	Command *string `json:"command,omitempty"`
	Reason  string  `json:"reason,omitempty"`
	Block   bool    `json:"block"`
}

func call(p envelope) (adapter.Request, error) {
	e := p.Event
	if e.Tool == "" || e.CallID == "" || e.Input == nil {
		return adapter.Request{}, errPayload
	}
	op, err := adapter.Operation(e.Input)
	if err != nil {
		return adapter.Request{}, errPayload
	}
	req := adapter.Request{Session: p.Session, CallID: e.CallID}
	if e.Tool == "bash" {
		var command *string
		if json.Unmarshal(e.Input["command"], &command) != nil || command == nil {
			return adapter.Request{}, errPayload
		}
		req.Destination, req.Text, req.Operation = exitcheck.Command{}, *command, op
	} else {
		if err = adapter.CheckUnrestorable(op); err != nil {
			return adapter.Request{}, err
		}
		req.Destination, req.Text = exitcheck.ExternalSend(e.Tool), op
	}
	req.Encode = func(r adapter.Response) ([]byte, error) {
		if e.Tool != "bash" && r.Replacement != nil {
			return nil, errPayload
		}
		return json.Marshal(decision{Command: r.Replacement})
	}
	return req, nil
}

type toolResult struct {
	User    string            `json:"user"`
	Content []json.RawMessage `json:"content"`
	IsError bool              `json:"isError,omitempty"`
}

func result(p envelope) (adapter.Request, error) {
	e := p.Event
	if e.Content == nil || e.CallID == "" || e.Tool == "" {
		return adapter.Request{}, errPayload
	}
	raw, err := json.Marshal(e.Content)
	if err != nil {
		return adapter.Request{}, err
	}
	encode := func(r adapter.Response) ([]byte, error) {
		out := toolResult{User: r.User}
		if json.Unmarshal([]byte(*r.Replacement), &out.Content) != nil || out.Content == nil {
			return nil, errPayload
		}
		if r.Context != "" {
			line, marshalErr := json.Marshal(map[string]string{"type": "text", "text": r.Context})
			if marshalErr != nil {
				return nil, marshalErr
			}
			out.Content = append(out.Content, line)
		}
		return json.Marshal(out)
	}
	return adapter.Request{Session: p.Session, CallID: e.CallID, Text: string(raw), Encode: encode}, nil
}

func handled(reason string) []byte {
	return []byte(`{"action":"handled","reason":` + quoted(reason) + `}`)
}

func deny(reason string) []byte {
	data, err := json.Marshal(decision{Block: true, Reason: reason})
	if err != nil {
		return []byte(`{"block":true,"reason":"[igy] blocked"}`)
	}
	return data
}

func withhold(reason string) []byte {
	text := quoted(reason)
	line := json.RawMessage(`{"type":"text","text":` + text + `}`)
	data, err := json.Marshal(toolResult{IsError: true, User: reason, Content: []json.RawMessage{line}})
	if err != nil {
		return []byte(`{"isError":true,"user":"[igy] blocked","content":[{"type":"text","text":"[igy] blocked"}]}`)
	}
	return data
}

func quoted(reason string) string {
	data, err := json.Marshal(reason)
	if err != nil {
		return `"[igy] blocked"`
	}
	return string(data)
}
