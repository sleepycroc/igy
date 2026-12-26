package detect

import (
	"strings"

	"github.com/sleepycroc/igy/internal/exitcheck"
)

// ContextRegions visits plain text and raw JSON string contents in source
// order. Decode nested containers only to map their value boundaries;
// matching still runs exclusively against the original source bytes.
func ContextRegions(text string, visit func(start, end int)) {
	scope := NewContextScope()
	scope.mode = replayRegions
	scope.records(text, func(field string, start int, name string) {
		if ProtocolIdentifier(name) {
			return
		}
		if strings.Contains(field, `\`) && strings.ContainsAny(field, `[{`) {
			for decoded, source := range exitcheck.DecodedViews(field) {
				ContextRegions(decoded, func(i, j int) {
					visit(start+source(i), start+source(j))
				})
				return
			}
		}
		visit(start, start+len(field))
	})
}

// ProtocolIdentifier fields carry names and references, not free text.
func ProtocolIdentifier(name string) bool {
	switch name {
	case "name", "role", "model", "type", "id", "tool_call_id", "call_id":
		return true
	}
	return false
}
