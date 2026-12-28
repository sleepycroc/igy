// Package mcp serves a read-only listing of token metadata to Model Context
// Protocol clients over the stdio transport. It has no network code: the
// only channels are the reader and writer handed to Serve.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"unicode/utf8"
)

// Entry is the complete wire form of one listed token. It has no field for
// a value, so nothing the server returns can carry one. Times are RFC 3339
// in UTC; unobserved times are empty and omitted.
type Entry struct {
	Token         string `json:"token"`
	Type          string `json:"type"`
	Provider      string `json:"provider"`
	Label         string `json:"label"`
	State         string `json:"state"`
	Created       string `json:"created"`
	LastUserInput string `json:"last_user_input,omitempty"`
	LastAIOutput  string `json:"last_ai_output,omitempty"`
	DeletedAt     string `json:"deleted_at,omitempty"`
}

// Server answers MCP requests with the entries List returns.
type Server struct {
	// Log receives diagnostics for the user; it never reaches the client.
	Log     io.Writer
	List    func(context.Context) ([]Entry, error)
	Version string
}

// ToolName is the only tool the server offers.
const ToolName = "list_tokens"

// MaxMessage bounds one newline-delimited JSON-RPC message.
const MaxMessage = 1 << 20

var versions = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

const (
	codeParse          = -32700
	codeInvalidRequest = -32600
	codeMethod         = -32601
	codeParams         = -32602
	codeInternal       = -32603
)

type request struct {
	JSONRPC, Method string
	ID, Params      json.RawMessage
}

// object decodes a JSON object with case-sensitive member names. Struct
// decoding in encoding/json matches names case-insensitively, which would let
// a member such as "ID" stand in for "id" and be echoed back.
func object(raw []byte) (map[string]json.RawMessage, bool) {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil || m == nil {
		return nil, false
	}
	return m, true
}

// member returns the member as a string, or "" when it is absent or not a string.
func member(m map[string]json.RawMessage, key string) string {
	var s string
	if json.Unmarshal(m[key], &s) != nil {
		return ""
	}
	return s
}

type rpcError struct {
	Message string `json:"message"`
	Code    int    `json:"code"`
}

type response struct {
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
}

var null = json.RawMessage("null")

// Serve handles one client until in ends. Error messages are fixed strings:
// no part of a request is ever written back, so text a client sends cannot
// be reflected into the model's context.
func (s Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 64<<10), MaxMessage)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		if r, ok := s.message(ctx, line); ok {
			if err := write(out, r); err != nil {
				return err
			}
		}
	}
	err := scanner.Err()
	if errors.Is(err, bufio.ErrTooLong) {
		return errors.Join(write(out, failure(null, codeParse, "message too large")), err)
	}
	return err
}

func write(out io.Writer, r any) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_, err = out.Write(append(b, '\n'))
	return err
}

func failure(id json.RawMessage, code int, message string) response {
	return response{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: message}}
}

func success(id json.RawMessage, result any) response {
	return response{JSONRPC: "2.0", ID: id, Result: result}
}

// message answers one line: a request, a notification, or a batch (allowed
// by the 2024-11-05 and 2025-03-26 revisions) answered with one array.
func (s Server) message(ctx context.Context, line []byte) (any, bool) {
	if !utf8.Valid(line) {
		// JSON text is UTF-8 (RFC 8259); an id with invalid bytes must not
		// be echoed into a reply.
		return failure(null, codeParse, "parse error"), true
	}
	if line[0] != '[' {
		return s.handle(ctx, line)
	}
	var batch []json.RawMessage
	if json.Unmarshal(line, &batch) != nil {
		return failure(null, codeParse, "parse error"), true
	}
	if len(batch) == 0 {
		return failure(null, codeInvalidRequest, "invalid request"), true
	}
	var replies []response
	for _, m := range batch {
		if r, ok := s.handle(ctx, m); ok {
			replies = append(replies, r)
		}
	}
	return replies, len(replies) > 0
}

// decode returns the request in one message, or the error response for a
// message that is not a valid request object. An invalid object is not a
// notification either: it gets an error, with its id only when that id is
// valid.
func decode(line []byte) (request, *response) {
	if line[0] != '{' {
		if json.Valid(line) {
			r := failure(null, codeInvalidRequest, "invalid request")
			return request{}, &r
		}
		r := failure(null, codeParse, "parse error")
		return request{}, &r
	}
	m, ok := object(line)
	if !ok {
		r := failure(null, codeParse, "parse error")
		return request{}, &r
	}
	req := request{JSONRPC: member(m, "jsonrpc"), Method: member(m, "method"), ID: m["id"], Params: m["params"]}
	idOK := req.ID == nil || validID(req.ID)
	if req.JSONRPC != "2.0" || !isString(m["method"]) || !structured(req.Params) || !idOK {
		id := null
		if req.ID != nil && idOK {
			id = canonicalID(req.ID)
		}
		r := failure(id, codeInvalidRequest, "invalid request")
		return request{}, &r
	}
	req.ID = canonicalID(req.ID)
	return req, nil
}

// canonicalID re-encodes a string id, so a reply never repeats escapes such
// as a lone surrogate that the client wrote. Number ids are ASCII already.
func canonicalID(id json.RawMessage) json.RawMessage {
	var s string
	if id == nil || id[0] != '"' || json.Unmarshal(id, &s) != nil {
		return id
	}
	b, err := json.Marshal(s)
	if err != nil {
		return null
	}
	return b
}

// handle returns false for notifications, which never get a response.
func (s Server) handle(ctx context.Context, line []byte) (response, bool) {
	req, invalid := decode(line)
	if invalid != nil {
		return *invalid, true
	}
	if req.ID == nil {
		return response{}, false
	}
	switch req.Method {
	case "initialize":
		return s.initialize(req)
	case "ping":
		return success(req.ID, struct{}{}), true
	case "tools/list":
		return success(req.ID, map[string]any{"tools": []any{tool}}), true
	case "tools/call":
		return s.call(ctx, req)
	default:
		return failure(req.ID, codeMethod, "method not found"), true
	}
}

func isString(raw json.RawMessage) bool {
	var s string
	return len(raw) > 0 && raw[0] == '"' && json.Unmarshal(raw, &s) == nil
}

// structured reports whether params is absent, an object, or an array, the
// only forms JSON-RPC allows.
func structured(params json.RawMessage) bool {
	return params == nil || len(params) > 0 && (params[0] == '{' || params[0] == '[')
}

func validID(id json.RawMessage) bool {
	var v any
	if json.Unmarshal(id, &v) != nil {
		return false
	}
	switch v.(type) {
	case string, float64:
		return true
	default:
		return false
	}
}

const instructions = "igy replaces saved secrets and personal data with placeholder tokens such as " +
	"⟦KEY:openai_test_7f3aQ⟧. Call " + ToolName + " to see which tokens exist (for example before asking " +
	"the user for a credential). Use a token in place of the value; igy restores it only where its " +
	"policy allows. Real values are never available through this server."

func (s Server) initialize(req request) (response, bool) {
	var requested string
	if len(req.Params) > 0 {
		p, ok := object(req.Params)
		if !ok {
			return failure(req.ID, codeParams, "invalid params"), true
		}
		requested = member(p, "protocolVersion")
	}
	version := versions[0]
	if slices.Contains(versions, requested) {
		version = requested
	}
	return success(req.ID, map[string]any{
		"protocolVersion": version,
		"capabilities":    map[string]any{"tools": map[string]any{}},
		"serverInfo":      map[string]string{"name": "igy", "version": s.Version},
		"instructions":    instructions,
	}), true
}

var tool = map[string]any{
	"name":  ToolName,
	"title": "List igy tokens",
	"description": "List every igy placeholder token with its public metadata: type, provider, label, " +
		"state (live or deleted), and when it was created and last seen in user input or AI output. " +
		"Takes no arguments. Never returns real values.",
	"inputSchema": map[string]any{
		"type": "object", "properties": map[string]any{}, "additionalProperties": false,
	},
	"outputSchema": map[string]any{
		"type":     "object",
		"required": []string{"tokens"},
		"properties": map[string]any{
			"tokens": map[string]any{"type": "array", "items": map[string]any{
				"type":     "object",
				"required": []string{"token", "type", "provider", "label", "state", "created"},
				"properties": map[string]any{
					"token": str, "type": str, "provider": str, "label": str,
					"state":   map[string]any{"type": "string", "enum": []string{"live", "deleted"}},
					"created": stamp, "last_user_input": stamp, "last_ai_output": stamp, "deleted_at": stamp,
				},
			}},
		},
	},
	"annotations": map[string]any{
		"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false,
	},
}

var (
	str   = map[string]any{"type": "string"}
	stamp = map[string]any{"type": "string", "format": "date-time"}
)

type text struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type callResult struct {
	StructuredContent any    `json:"structuredContent,omitempty"`
	Content           []text `json:"content"`
	IsError           bool   `json:"isError,omitempty"`
}

func toolError(id json.RawMessage, message string) (response, bool) {
	return success(id, callResult{Content: []text{{"text", message}}, IsError: true}), true
}

func (s Server) call(ctx context.Context, req request) (response, bool) {
	p, ok := object(req.Params)
	if !ok {
		return failure(req.ID, codeParams, "invalid params"), true
	}
	if member(p, "name") != ToolName {
		return failure(req.ID, codeParams, "unknown tool; the only tool is "+ToolName), true
	}
	if !empty(p["arguments"]) {
		return toolError(req.ID, ToolName+" takes no arguments")
	}
	entries, err := s.List(ctx)
	if err != nil {
		if s.Log != nil {
			if _, logErr := fmt.Fprintf(s.Log, "igy mcp: %s: %v\n", ToolName, err); logErr != nil {
				return failure(req.ID, codeInternal, "internal error"), true
			}
		}
		return toolError(req.ID, "igy could not read the vault metadata. Ask the user to run `igy list` "+
			"in a terminal with the same IGY_HOME to see why.")
	}
	if entries == nil {
		entries = []Entry{}
	}
	listing := map[string][]Entry{"tokens": entries}
	b, err := json.Marshal(listing)
	if err != nil {
		return toolError(req.ID, "igy could not encode the listing")
	}
	return success(req.ID, callResult{Content: []text{{"text", string(b)}}, StructuredContent: listing}), true
}

func empty(args json.RawMessage) bool {
	if len(args) == 0 {
		return true
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(args, &m) != nil {
		return bytes.Equal(bytes.TrimSpace(args), null)
	}
	return len(m) == 0
}
