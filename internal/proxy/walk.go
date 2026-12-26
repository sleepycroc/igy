package proxy

import (
	"maps"
	"slices"

	"github.com/sleepycroc/igy/internal/detect"
)

type fieldWalker struct {
	value func(string, detect.TextField) (string, error)
	name  func(string) (string, error)
}

func walk(v any, visit, name func(string) (string, error)) (any, error) {
	w := fieldWalker{
		value: func(text string, _ detect.TextField) (string, error) { return visit(text) },
		name:  name,
	}
	return w.walk(v, detect.Protocol)
}

// Member names can contain user data too. Never overwrite a different
// member when two names would map to the same handle. Numbers are left
// as they are; they are matched after all strings (numberPass).
func (w fieldWalker) walk(v any, field detect.TextField) (any, error) {
	var err error
	switch t := v.(type) {
	case string:
		return w.value(t, field)
	case []any:
		for i, item := range t {
			t[i], err = w.walk(item, field)
			if err != nil {
				return nil, err
			}
		}
	case object:
		for _, k := range slices.Sorted(maps.Keys(t)) {
			key, keyErr := w.name(k)
			if keyErr != nil {
				return nil, keyErr
			}
			value, valueErr := w.member(k, t[k], field)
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

func (w fieldWalker) member(key string, value any, field detect.TextField) (any, error) {
	text, ok := value.(string)
	if ok && detect.ProtocolIdentifier(key) && !numericDocument(text) {
		return w.name(text)
	}
	return w.walk(value, field.Member(key))
}
