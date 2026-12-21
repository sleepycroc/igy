package codex

import (
	"encoding/json"
	"encoding/json/jsontext"
	"errors"

	"github.com/sleepycroc/igy/internal/adapter"
	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/exitcheck"
)

var errPayload = errors.New("unexpected Codex hook payload")

type payload struct {
	Session engine.Session             `json:"session_id"`
	Event   string                     `json:"hook_event_name"`
	Prompt  *string                    `json:"prompt"`
	Tool    string                     `json:"tool_name"`
	Input   map[string]json.RawMessage `json:"tool_input"`
	CallID  string                     `json:"tool_use_id"`
	Result  json.RawMessage            `json:"tool_response"`
}

func parse(event string) func([]byte) (adapter.Request, error) {
	return func(raw []byte) (adapter.Request, error) {
		var p payload
		if !jsontext.Value(raw).IsValid() || json.Unmarshal(raw, &p) != nil || p.Event != event {
			return adapter.Request{}, errPayload
		}
		return p.request()
	}
}

func (p payload) request() (adapter.Request, error) {
	req := adapter.Request{Session: p.Session, CallID: p.CallID, Encode: p.encode}
	switch p.Event {
	case "UserPromptSubmit":
		if p.Prompt == nil {
			return adapter.Request{}, errPayload
		}
		req.Text = *p.Prompt
	case "PostToolUse":
		if len(p.Result) == 0 {
			return adapter.Request{}, errPayload
		}
		// Bash sends a string; other tools may send structured JSON.
		if p.Result[0] == '"' {
			if err := json.Unmarshal(p.Result, &req.Text); err != nil {
				return adapter.Request{}, err
			}
		} else {
			req.Text = string(p.Result)
		}
	case "PreToolUse":
		if p.Tool == "" || p.Input == nil {
			return adapter.Request{}, errPayload
		}
		op, err := adapter.Operation(p.Input)
		if err != nil {
			return adapter.Request{}, err
		}
		if p.Tool != "Bash" {
			if err = adapter.CheckUnrestorable(op); err != nil {
				return adapter.Request{}, err
			}
			req.Text, req.Destination = op, exitcheck.ExternalSend(p.Tool)
			break
		}
		if json.Unmarshal(p.Input["command"], &req.Text) != nil || req.Text == "" {
			return adapter.Request{}, errPayload
		}
		req.Operation, req.Destination = op, exitcheck.Command{}
	default:
		return adapter.Request{}, errPayload
	}
	return req, nil
}

type output struct {
	Specific specific `json:"hookSpecificOutput"`
}

type specific struct {
	Event    string            `json:"hookEventName"`
	Context  string            `json:"additionalContext,omitempty"`
	Input    map[string]string `json:"updatedInput,omitempty"`
	Decision string            `json:"permissionDecision,omitempty"`
	Reason   string            `json:"permissionDecisionReason,omitempty"`
}

// Codex cannot replace a successful tool result. Leave it successful:
// the proxy masks model input and the scrubber handles CommandExecution.
func (p payload) encode(r adapter.Response) ([]byte, error) {
	s := specific{Event: p.Event, Context: r.Context}
	if p.Event == "PreToolUse" && r.Replacement != nil {
		if p.Tool != "Bash" {
			return nil, errPayload
		}
		// Codex rejects updatedInput without allow. Never issue a blanket
		// decision for unmodified commands or PermissionRequest events.
		s.Decision = "allow"
		s.Input = map[string]string{"command": *r.Replacement}
	}
	return json.Marshal(output{s})
}

func deny(reason string) []byte {
	data, err := json.Marshal(output{specific{Event: "PreToolUse", Decision: "deny", Reason: reason}})
	if err != nil {
		return []byte(`{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny"}}`)
	}
	return data
}

func block(reason string) []byte {
	data, err := json.Marshal(map[string]string{"decision": "block", "reason": reason})
	if err != nil {
		return []byte(`{"decision":"block","reason":"[igy] blocked"}`)
	}
	return data
}
