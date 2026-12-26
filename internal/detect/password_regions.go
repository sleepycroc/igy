package detect

import (
	"encoding/json"
	"strings"
)

// ContextRegions yields free text between JSON records, never a record's
// keys or values. A quoted scalar can be a whole JSON Lines record too.
func ContextRegions(text string, visit func(start, end int)) {
	scope := NewContextScope()
	scope.mode = replayRegions
	scope.records(text, func(field string, start int, _ string) {
		offset, plain := 0, 0
		for line := range strings.SplitSeq(field, "\n") {
			if json.Valid([]byte(line)) {
				if plain < offset {
					visit(start+plain, start+offset)
				}
				plain = offset + len(line) + 1
			}
			offset += len(line) + 1
		}
		if plain < len(field) {
			visit(start+plain, start+len(field))
		}
	})
}

// ProtocolIdentifier fields carry names and references, not free text.
func ProtocolIdentifier(name string) bool {
	switch name {
	case "name", "role", "model", "type", "id", "tool_call_id", "call_id", "tool_use_id", "tool_name":
		return true
	}
	return false
}

// A credential-looking example inside a declaration or identifier is
// still protocol data. Keep it visible even during explicit site discovery.
func credentialFields(raw []byte, base int, visit fieldVisitor) fieldVisitor {
	fields := Protocol.StringFields(raw)
	return func(value string, start int, name string) {
		end := start - base + len(value) + 1
		if fields[end] != Schema && !ProtocolIdentifier(name) {
			visit(value, start, name)
		}
	}
}
