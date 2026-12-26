package proxy

import (
	"maps"
	"slices"

	"github.com/sleepycroc/igy/internal/detect"
)

// Member names can contain user data too. Never overwrite a different
// member when two names would map to the same handle. Numbers are left
// as they are; they are matched after all strings (numberPass).
func walk(v any, visit, name func(string) (string, error)) (any, error) {
	var err error
	switch t := v.(type) {
	case string:
		return visit(t)
	case []any:
		for i, item := range t {
			t[i], err = walk(item, visit, name)
			if err != nil {
				return nil, err
			}
		}
	case object:
		for _, k := range slices.Sorted(maps.Keys(t)) {
			key, keyErr := name(k)
			if keyErr != nil {
				return nil, keyErr
			}
			child := visit
			if isIdentifier(k, t[k]) {
				child = name
			}
			value, valueErr := walk(t[k], child, name)
			if valueErr != nil {
				return nil, valueErr
			}
			if key != k {
				if _, exists := t[key]; exists {
					return nil, errWire
				}
				delete(t, k)
			}
			t[key] = value
		}
	}
	return v, nil
}

func isIdentifier(key string, value any) bool {
	text, ok := value.(string)
	return ok && detect.ProtocolIdentifier(key) && !numericDocument(text)
}
