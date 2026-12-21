package proxy

import (
	"encoding/json"
	"encoding/json/jsontext"

	"github.com/sleepycroc/igy/internal/token"
)

// documentStrings is pass 1 for one model-bound string. A numeric document
// has its strings masked and is remembered for pass 2; any other text takes
// the text path unchanged.
func (mask textMask) documentStrings(n *numberIndex, s string) (string, error) {
	if !numericDocument(s) {
		return mask.text(s)
	}
	edits, err := mask.stringEdits(n, s)
	if err != nil {
		return "", err
	}
	result := apply(s, edits)
	// A masked member name must not collide with another member.
	if jsontext.Value(s).IsValid() && !jsontext.Value(result).IsValid() {
		return "", errWire
	}
	n.pending[result] = true
	return result, nil
}

func (mask textMask) stringEdits(n *numberIndex, doc string) ([]edit, error) {
	values, err := scalarsOf(doc)
	if err != nil {
		return nil, err
	}
	whole, err := n.spanning(doc, values)
	if err != nil {
		return nil, err
	}
	var edits []edit
	for i, v := range values {
		if v.kind != jsontext.KindString {
			continue
		}
		var more []edit
		switch content, unquoteErr := jsontext.AppendUnquote(nil, v.raw); {
		case unquoteErr != nil:
			return nil, errWire
		case whole[i]:
			more, err = mask.wholeString(v)
		case numericDocument(string(content)):
			more, err = within(v.raw, v.start, func(inner string) ([]edit, error) { return mask.stringEdits(n, inner) })
		default:
			more, err = mask.stringToken(v, string(content))
		}
		if err != nil {
			return nil, err
		}
		edits = append(edits, more...)
	}
	return edits, nil
}

// stringToken masks one string as the text path masks a document member:
// its source bytes are scanned as sent, its decoded value is masked as
// text, and when the two disagree the decoded result is encoded and
// scanned once more. A token that ends up unchanged keeps its exact bytes.
func (mask textMask) stringToken(v scalar, decoded string) ([]edit, error) {
	content := v.raw[1 : len(v.raw)-1]
	scanned, err := mask.scan(content)
	if err != nil {
		return nil, err
	}
	walked, err := mask.text(decoded)
	if err != nil {
		return nil, err
	}
	if scanned == content && walked == decoded {
		return nil, nil
	}
	candidate := `"` + scanned + `"`
	if back, unquoteErr := jsontext.AppendUnquote(nil, candidate); unquoteErr == nil && string(back) == walked {
		return []edit{{candidate, v.start, v.end}}, nil
	}
	encoded, err := json.Marshal(walked)
	if err != nil {
		return nil, errWire
	}
	final, err := mask.scan(string(encoded))
	if err != nil {
		return nil, err
	}
	if _, parseErr := token.Parse(final); parseErr == nil {
		return mask.handleString(final, v)
	}
	if !jsontext.Value(final).IsValid() {
		return nil, errWire
	}
	return []edit{{final, v.start, v.end}}, nil
}

// A saved value spelled with its quotes covers the whole token.
func (mask textMask) wholeString(v scalar) ([]edit, error) {
	masked, err := mask.scan(v.raw)
	if err != nil {
		return nil, err
	}
	if _, parseErr := token.Parse(masked); parseErr != nil {
		return nil, errWire
	}
	return mask.handleString(masked, v)
}

func (mask textMask) handleString(handle string, v scalar) ([]edit, error) {
	quoted, err := quote(handle)
	if err != nil {
		return nil, err
	}
	return []edit{{quoted, v.start, v.end}}, nil
}

// spanning checks saved values against the source bytes of a document. A
// value made only of structure (brackets, separators, quotes, whitespace)
// is not data and never counts. A value inside one string or number is
// handled with it, and one covering a whole quoted string replaces that
// string. Any other value mixing data with structure cannot be masked
// without changing the document: refuse it.
func (n *numberIndex) spanning(doc string, values []scalar) (map[int]bool, error) {
	m, err := n.saved()
	if err != nil {
		return nil, err
	}
	hits, err := m.find(doc, true)
	if err != nil {
		return nil, err
	}
	whole := make(map[int]bool)
	for _, hit := range hits {
		data, inside, token := locate(hit, values)
		if token >= 0 {
			whole[token] = true
		} else if data && !inside {
			return nil, errWire
		}
	}
	return whole, nil
}

// locate reports whether a hit touches data bytes, whether it lies inside
// one string's content or one number, and which string it covers with its
// quotes (-1 for none). Literals are data that can never be masked.
func locate(hit escapedMatch, values []scalar) (data, inside bool, whole int) {
	whole = -1
	for i, v := range values {
		start, end := v.start, v.end
		switch v.kind {
		case jsontext.KindString:
			if hit.start == v.start && hit.end == v.end {
				whole = i
			}
			start, end = start+1, end-1
		case jsontext.KindNumber:
		case jsontext.KindInvalid, jsontext.KindNull, jsontext.KindFalse, jsontext.KindTrue,
			jsontext.KindBeginObject, jsontext.KindEndObject, jsontext.KindBeginArray, jsontext.KindEndArray:
			data = data || hit.start < end && start < hit.end
			continue
		}
		data = data || hit.start < end && start < hit.end
		inside = inside || start <= hit.start && hit.end <= end
	}
	return data, inside, whole
}
