package proxy

import (
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"strings"
	"unicode"

	"github.com/sleepycroc/igy/internal/token"
)

// errTextPath sends a whole document back to the text path: a saved value
// without a letter or digit is structure as much as data (#53), so the
// document path never replaces it and the request gets main's result.
var errTextPath = errors.New("document holds a structural saved value")

// documentStrings is pass 1 for one model-bound string. A numeric document
// has its strings masked and is remembered with its source for pass 2; any
// other text takes the text path unchanged.
func (mask textMask) documentStrings(n *numberIndex, s string) (string, error) {
	if !numericDocument(s) {
		return mask.text(s)
	}
	edits, err := mask.stringEdits(n, s)
	if errors.Is(err, errTextPath) {
		return mask.textPath(n, s)
	}
	if err != nil {
		return "", err
	}
	result := apply(s, edits)
	n.pending[result] = append(n.pending[result], s)
	return result, nil
}

// textPath masks a document as main does, refusing a result that lost the
// document's shape. Its numbers are not rewritten, so pass 2 refuses the
// request if one of the source's numbers is saved.
func (mask textMask) textPath(n *numberIndex, s string) (string, error) {
	_, numbers, err := documentParts(s)
	if err != nil {
		return "", err
	}
	result, err := mask.text(s)
	if err != nil {
		return "", err
	}
	if shapeOf(s) != shapeOf(result) {
		return "", errWire
	}
	n.unmasked = append(n.unmasked, numbers...)
	return result, nil
}

// stringEdits masks every string and name of one document layer; nested
// numeric documents get the same treatment at every depth.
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
			more, err = mask.nestedDocument(n, v)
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

// nestedDocument masks a string holding a numeric document. Its edits keep
// every other source byte, unless this layer spells a saved value the inner
// layer cannot see (an escape spelling); then the token is re-encoded the
// way the text path encodes a document member, and refused if such a value
// still remains. A value the inner layer sees is its own to mask.
func (mask textMask) nestedDocument(n *numberIndex, v scalar) ([]edit, error) {
	content, offsets, err := unquote(v.raw)
	if err != nil {
		return nil, err
	}
	inner, err := mask.stringEdits(n, content)
	if err != nil {
		return nil, err
	}
	m, err := n.saved()
	if err != nil {
		return nil, err
	}
	kept, err := within(v.start, offsets, inner)
	if err != nil {
		return nil, err
	}
	shifted := make([]edit, len(kept))
	for i, e := range kept {
		shifted[i] = edit{e.text, e.start - v.start, e.end - v.start}
	}
	masked := apply(content, inner)
	if hidden, findErr := hiddenFrom(m, apply(v.raw, shifted), masked); findErr != nil || !hidden {
		return kept, findErr
	}
	encoded, err := json.Marshal(masked)
	if err != nil {
		return nil, errWire
	}
	if hidden, findErr := hiddenFrom(m, string(encoded), masked); findErr != nil || hidden {
		return nil, errWire
	}
	return []edit{{string(encoded), v.start, v.end}}, nil
}

// hiddenFrom reports whether a token's bytes hold a saved value that its
// decoded content does not.
func hiddenFrom(m *matcher, raw, content string) (bool, error) {
	hits, err := m.find(raw, true)
	if err != nil {
		return false, err
	}
	for _, hit := range hits {
		if !strings.Contains(content, hit.value) {
			return true, nil
		}
	}
	return false, nil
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

// spanning checks saved values against the source bytes of a document
// layer. A structural value sends the document to the text path. A value
// inside one string or number is handled with it, and one covering a whole
// quoted string replaces that string. A value mixing data with structure
// cannot be masked without changing the document: refuse it.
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
		if structural(hit.value) {
			return nil, errTextPath
		}
		switch inside, token := locate(hit, values); {
		case token >= 0:
			whole[token] = true
		case !inside:
			return nil, errWire
		}
	}
	return whole, nil
}

func structural(value string) bool {
	return !strings.ContainsFunc(value, func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) })
}

// locate reports whether a hit lies inside one string's content or one
// number, and which string it covers with its quotes (-1 for none).
func locate(hit escapedMatch, values []scalar) (inside bool, whole int) {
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
			continue
		}
		inside = inside || start <= hit.start && hit.end <= end
	}
	return inside, whole
}
