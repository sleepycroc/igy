package claude

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/sleepycroc/igy/internal/adapter"
	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
)

type payload struct {
	Session  engine.Session             `json:"session_id"`
	Event    string                     `json:"hook_event_name"`
	Prompt   string                     `json:"prompt"`
	Tool     string                     `json:"tool_name"`
	CallID   string                     `json:"tool_use_id"`
	Cwd      string                     `json:"cwd"`
	Input    map[string]json.RawMessage `json:"tool_input"`
	Response json.RawMessage            `json:"tool_response"`
}

type output struct {
	System   string   `json:"systemMessage,omitempty"`
	Specific specific `json:"hookSpecificOutput"`
}

type specific struct {
	Input      map[string]json.RawMessage `json:"updatedInput,omitempty"`
	Event      string                     `json:"hookEventName"`
	Decision   string                     `json:"permissionDecision,omitempty"`
	Reason     string                     `json:"permissionDecisionReason,omitempty"`
	Context    string                     `json:"additionalContext,omitempty"`
	ToolOutput json.RawMessage            `json:"updatedToolOutput,omitempty"`
}

var (
	errPayload = errors.New("unexpected Claude Code hook payload")
	// errUnrestorable denies a tool whose input igy cannot rewrite field by field.
	errUnrestorable = errors.New("tool input cannot carry restored values")
)

// restorable names the single input field that receives restored values.
// Other fields keep their tokens: an Edit old_string with a token fails to
// match instead of exposing a value.
var restorable = map[string]string{"Bash": "command", "Write": "content", "Edit": "new_string"}

func parse(event string, build func(payload) (adapter.Request, error)) func([]byte) (adapter.Request, error) {
	return func(raw []byte) (adapter.Request, error) {
		var p payload
		if err := json.Unmarshal(raw, &p); err != nil || p.Event != event {
			return adapter.Request{}, errPayload
		}
		return build(p)
	}
}

func prompt(p payload) (adapter.Request, error) {
	return adapter.Request{Session: p.Session, Text: p.Prompt, Encode: encoder(p, nil)}, nil
}

func preTool(p payload) (adapter.Request, error) {
	op, err := operation(p.Input)
	if err != nil {
		return adapter.Request{}, errPayload
	}
	field, ok := restorable[p.Tool]
	if !ok {
		// Any handle, in any encoded layer, denies a tool igy cannot rewrite.
		for view := range exitcheck.DecodedViews(op) {
			if len(token.Scan(view)) != 0 {
				return adapter.Request{}, errUnrestorable
			}
		}
		apply := func(s *specific, text string) error {
			if text != op {
				return errUnrestorable
			}
			return nil
		}
		return adapter.Request{
			Session: p.Session, CallID: p.CallID, Text: op,
			Destination: exitcheck.ExternalSend(p.Tool), Encode: encoder(p, apply),
		}, nil
	}
	var text string
	if err = json.Unmarshal(p.Input[field], &text); err != nil {
		return adapter.Request{}, errPayload
	}
	dst, err := destination(p)
	if err != nil {
		return adapter.Request{}, err
	}
	apply := func(s *specific, restored string) error {
		value, marshalErr := json.Marshal(restored)
		s.Input = make(map[string]json.RawMessage, len(p.Input))
		for k, v := range p.Input {
			s.Input[k] = v
		}
		s.Input[field] = value
		return marshalErr
	}
	return adapter.Request{
		Session: p.Session, CallID: p.CallID, Text: text, Operation: op,
		Destination: dst, Encode: encoder(p, apply),
	}, nil
}

// operation re-encodes the decoded input without HTML escaping, so the policy
// sees every field (decision 49) and escaped delimiters as literal handles.
func operation(input map[string]json.RawMessage) (string, error) {
	raw, err := json.Marshal(input)
	if err != nil {
		return "", err
	}
	var value any
	if err = json.Unmarshal(raw, &value); err != nil {
		return "", err
	}
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	err = enc.Encode(value)
	return strings.TrimSuffix(b.String(), "\n"), err
}

// destination binds file tools to the resolved write target, so a symlink
// named like a source file cannot launder a secret-file classification.
func destination(p payload) (exitcheck.Destination, error) {
	if p.Tool == "Bash" {
		return exitcheck.Command{}, nil
	}
	var path string
	if err := json.Unmarshal(p.Input["file_path"], &path); err != nil || path == "" {
		return nil, errPayload
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(p.Cwd, path)
	}
	resolved, err := filepath.EvalSymlinks(path)
	if errors.Is(err, os.ErrNotExist) {
		resolved, err = filepath.Clean(path), nil
	}
	return exitcheck.File(resolved), err
}

// postTool masks the raw tool_response document. A replacement that is no
// longer valid JSON fails, and the hook then withholds the result.
func postTool(p payload) (adapter.Request, error) {
	if len(p.Response) == 0 {
		return adapter.Request{}, errPayload
	}
	apply := func(s *specific, masked string) error {
		if !json.Valid([]byte(masked)) {
			return errPayload
		}
		if masked != string(p.Response) {
			s.ToolOutput = json.RawMessage(masked)
		}
		return nil
	}
	return adapter.Request{
		Session: p.Session, CallID: p.CallID, Text: string(p.Response), Encode: encoder(p, apply),
	}, nil
}

// encoder never sets permissionDecision: "allow" would skip the user's
// permission prompt, while updatedInput alone keeps the normal flow.
func encoder(p payload, apply func(*specific, string) error) func(adapter.Response) ([]byte, error) {
	return func(r adapter.Response) ([]byte, error) {
		out := output{Specific: specific{Event: p.Event, Context: r.Context}, System: r.User}
		if r.Replacement != nil && apply != nil {
			if err := apply(&out.Specific, *r.Replacement); err != nil {
				return nil, err
			}
		}
		return json.Marshal(out)
	}
}

// Fixed replies for the unreachable case that a reason fails to encode.
const (
	denied = `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny",` +
		`"permissionDecisionReason":"[igy] blocked"},"systemMessage":"[igy] blocked"}`
	withheld = `{"hookSpecificOutput":{"hookEventName":"PostToolUse","updatedToolOutput":` +
		`{"stdout":"[igy] blocked","stderr":"","interrupted":false}},"systemMessage":"[igy] blocked"}`
)

func deny(reason string) []byte {
	data, err := json.Marshal(output{
		Specific: specific{Event: "PreToolUse", Decision: "deny", Reason: reason}, System: reason,
	})
	if err != nil {
		return []byte(denied)
	}
	return data
}

// withhold replaces a result igy could not mask, in the Bash result shape.
func withhold(reason string) []byte {
	result, err := json.Marshal(map[string]any{"stdout": reason, "stderr": "", "interrupted": false})
	if err != nil {
		return []byte(withheld)
	}
	data, err := json.Marshal(output{Specific: specific{Event: "PostToolUse", ToolOutput: result}, System: reason})
	if err != nil {
		return []byte(withheld)
	}
	return data
}
