package detect

import (
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"regexp"
	"slices"
	"strings"

	"github.com/sleepycroc/igy/internal/exitcheck"
)

// ContextValue is always byte-identical to the range in the source.
type ContextValue struct {
	Value string `json:"-"`
	Finding
}

// ContextScope excludes spellings a new registration could rewrite in
// a scalar or out-of-scope encoded field elsewhere in the same unit.
type ContextScope struct {
	reserved   map[string]struct{}
	nested     map[string]struct{}
	candidates map[string]bool
	carrier    bool
}

// NewContextScope starts one request, batch or transcript selection.
func NewContextScope() ContextScope {
	return ContextScope{
		reserved:   make(map[string]struct{}),
		nested:     make(map[string]struct{}),
		candidates: make(map[string]bool),
	}
}

// A saved spelling can span several JSON tokens, not just a single number.
var jsonSyntaxOnly = regexp.MustCompile(`^(?:true|false|null|[{}\[\]:,"\s\p{Z}\pN.+eE-])+$`)

// Allows reports whether a new registration can safely replay in this unit.
func (s ContextScope) Allows(candidate ContextValue) bool {
	value := candidate.Value
	if s.candidates[value] || !content.MatchString(value) || jsonSyntaxOnly.MatchString(value) {
		return false
	}
	// Saved values replay byte-for-byte inside later requests. Protect
	// these exact spellings even when the current input contains none.
	for _, literal := range [...]string{
		"<your-password>", "xxx", "****", "changeme", "${DB_PASSWORD}", "$PASSWORD",
		"password: must be 8+ chars", "true", "false", "null",
	} {
		if overlapsLiteral(value, literal) {
			return false
		}
	}
	for literal := range s.reserved {
		if strings.Contains(literal, value) {
			return false
		}
	}
	// A plain password must not claim a spelling inside an opaque
	// record. A KEY from an independent, unescaped assignment keeps
	// ownership; this is not discovery inside the nested document.
	if candidate.Type == Password {
		for text := range s.nested {
			if strings.Contains(text, value) {
				return false
			}
		}
	}
	return true
}

// ContextValues handles an individual input without a surrounding batch.
func ContextValues(text string, opts Options) []ContextValue {
	scope := NewContextScope()
	hits := scope.Values(text, opts)
	scope.Check(text)
	return slices.DeleteFunc(hits, func(v ContextValue) bool { return !scope.Allows(v) })
}

// Values visits plain text and top-level string values. Nested documents
// contribute scalar exclusions, never new credentials.
func (s ContextScope) Values(text string, opts Options) []ContextValue {
	if opts.RegisteredOnly {
		return nil
	}
	var result []ContextValue
	visit := func(field string, start int, name string) {
		result = append(result, s.fieldValues(field, start, name, opts)...)
	}
	s.records(text, visit)
	return slices.DeleteFunc(result, func(v ContextValue) bool {
		if !s.Allows(v) {
			return true
		}
		s.candidates[v.Value] = false
		return false
	})
}

// CheckCarrier walks the native envelope once after candidate collection.
// The value receiver keeps this mode local to the carrier walk.
func (s ContextScope) CheckCarrier(body []byte) {
	if len(s.candidates) != 0 {
		s.carrier = true
		s.document(body, 0, nil)
	}
}

type fieldVisitor func(raw string, start int, name string)

// records also recognizes JSON Lines and prefixed log records. Never scan
// the serialized spelling of a record as shell or chat text.
func (s ContextScope) records(text string, visit fieldVisitor) bool {
	if trimmed := strings.TrimLeft(text, " \t\r\n"); strings.HasPrefix(trimmed, `"`) && json.Valid([]byte(text)) {
		s.document(json.RawMessage(text), 0, visit)
		return true
	}
	at, budget := 0, 4*len(text)
	for pos := 0; pos < len(text); {
		next := strings.IndexAny(text[pos:], "[{")
		if next < 0 {
			break
		}
		start := pos + next
		pos = start + 1
		var raw json.RawMessage
		if err := json.NewDecoder(strings.NewReader(text[start:])).Decode(&raw); err != nil {
			var syntax *json.SyntaxError
			if !errors.As(err, &syntax) {
				break
			}
			budget -= int(syntax.Offset)
			if budget <= 0 {
				break
			}
			continue
		}
		if visit != nil && at < start {
			visit(text[at:start], at, "")
		}
		s.document(raw, start, visit)
		at = start + len(raw)
		pos = at
	}
	if visit != nil && at < len(text) {
		visit(text[at:], at, "")
	}
	return at != 0
}

func (s ContextScope) document(raw json.RawMessage, base int, visit fieldVisitor) {
	text := string(raw)
	dec := jsontext.NewDecoder(strings.NewReader(text), jsontext.AllowDuplicateNames(true))
	name := ""
	for {
		kind := dec.PeekKind()
		switch kind {
		case jsontext.KindInvalid:
			return
		case jsontext.KindBeginObject, jsontext.KindBeginArray, jsontext.KindEndObject, jsontext.KindEndArray:
			if _, err := dec.ReadToken(); err != nil {
				return
			}
			name = ""
			continue
		case jsontext.KindNull, jsontext.KindTrue, jsontext.KindFalse, jsontext.KindNumber, jsontext.KindString:
		}
		token, err := dec.ReadValue()
		if err != nil {
			return
		}
		if kind != jsontext.KindString {
			s.reserved[string(token)] = struct{}{}
			name = ""
			continue
		}
		end := int(dec.InputOffset())
		value, err := jsontext.AppendUnquote(nil, token)
		if err != nil {
			return
		}
		if strings.HasPrefix(strings.TrimLeft(text[end:], " \t\r\n"), ":") {
			name = string(value)
			s.reserved[name] = struct{}{}
			s.reserved[string(token[1:len(token)-1])] = struct{}{}
			continue
		}
		s.checkWholeValue(name, string(value))
		if s.carrier {
			s.checkField(name, string(token[1:len(token)-1]), string(value))
			name = ""
			continue
		}
		// Skip serialized command logs, not ordinary opaque strings.
		nested := s.records(string(value), nil)
		if visit != nil && nested && strings.Contains(string(value), `"`) {
			s.nested[string(value)] = struct{}{}
		} else if visit != nil {
			start := end - len(token) + 1
			visit(text[start:end-1], base+start, name)
		}
		name = ""
	}
}

func (s ContextScope) fieldValues(raw string, start int, name string, opts Options) []ContextValue {
	value := raw
	var source func(int) int
	if strings.Contains(raw, `\`) && (start > 0 || strings.Contains(raw, `\"`)) {
		for view, offsets := range exitcheck.DecodedViews(raw) {
			value, source = view, offsets
			break
		}
	}
	var result []ContextValue
	for _, hit := range leafContext(value, name, opts) {
		secret := value[hit.Start:hit.End]
		if source != nil {
			hit.Start, hit.End = source(hit.Start), source(hit.End)
			if raw[hit.Start:hit.End] != secret {
				s.reserved[secret] = struct{}{}
				continue
			}
		}
		hit.Start, hit.End = start+hit.Start, start+hit.End
		result = append(result, ContextValue{secret, hit})
	}
	return result
}

func leafContext(value, name string, opts Options) []Finding {
	if name == "" {
		return plainContext(value, opts)
	}
	s := scan{text: value, opts: opts}
	for line := range strings.SplitSeq(value, "\n") {
		if assignment.MatchString(line) {
			s.keys()
			break
		}
	}
	if memberName.MatchString(name) {
		site := passwordSite{syntax: memberValue, quote: '"'}
		if len(s.matches) == 0 && site.eligiblePassword(value, "") != "" {
			s.add(Password, span{0, len(value)}, generic)
		}
		return s.resolve()
	}
	return AddContext(value, s.resolve(), plainContext(value, opts))
}
