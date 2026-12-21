package adapter

import (
	"encoding/json"
	"errors"
	"strings"

	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
)

// ErrUnrestorable denies a tool whose input igy cannot rewrite field by field.
var ErrUnrestorable = errors.New("tool input cannot carry restored values")

// Operation re-encodes the decoded tool input without HTML escaping, so the
// policy sees every field (decision 49) and escaped delimiters as literal
// handles. Use it as Request.Operation, or as Text for unrewritable tools.
func Operation(input map[string]json.RawMessage) (string, error) {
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

// CheckUnrestorable returns ErrUnrestorable when any handle appears in any
// decoded layer of op, including JSON embedded as text. A tool igy cannot
// rewrite must never run with a handle, whatever its spelling.
func CheckUnrestorable(op string) error {
	for view := range exitcheck.DecodedViews(op) {
		if len(token.Scan(view)) != 0 {
			return ErrUnrestorable
		}
	}
	return nil
}
