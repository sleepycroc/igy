package proxy

import (
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"slices"
	"strings"
	"unicode"

	"github.com/sleepycroc/igy/internal/token"
)

// errTextPath sends a whole document back to the text path: a saved value
// that touches JSON structure (one without a letter or digit, #53, or one
// holding a quote, bracket, brace, colon or comma) is structure as much as
// data, so the document path never replaces it and the request gets main's
// result.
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
// document's shape; a whole document or string that is one saved value
// becomes its handle, as on main. Its numbers are not rewritten, so pass 2 refuses the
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
	m, err := n.saved()
	if err != nil {
		return "", err
	}
	var findErr error
	whole := func(x string) bool {
		hits, hitErr := m.find(x, true)
		findErr = errors.Join(findErr, hitErr)
		return slices.ContainsFunc(hits, func(h escapedMatch) bool {
			return strings.Trim(x[:h.start], jsonSpace) == "" && strings.Trim(x[h.end:], jsonSpace) == ""
		})
	}
	kept := wholeHandle(s, result, whole) || sameUnordered(s, result, whole)
	if findErr != nil {
		return "", findErr
	}
	if !kept {
		return "", errWire
	}
	n.unmasked = append(n.unmasked, numbers...)
	return result, nil
}

const jsonSpace = " \t\r\n"

// wholeHandle reports whether masking turned a whole document into one
// handle: what the handle replaced is one saved value (its own whitespace
// included), and the caller's whitespace outside it survives byte for byte.
func wholeHandle(source, masked string, whole func(string) bool) bool {
	inner := strings.Trim(masked, jsonSpace)
	lead := masked[:len(masked)-len(strings.TrimLeft(masked, jsonSpace))]
	trail := masked[len(strings.TrimRight(masked, jsonSpace)):]
	return handle(inner) && len(source) >= len(lead)+len(trail) &&
		strings.HasPrefix(source, lead) && strings.HasSuffix(source, trail) &&
		whole(source[len(lead):len(source)-len(trail)])
}

// stringEdits masks every string and name of one document layer; nested
// numeric documents get the same treatment at every depth.
func (mask textMask) stringEdits(n *numberIndex, doc string) ([]edit, error) {
	values, err := scalarsOf(doc)
	if err != nil {
		return nil, err
	}
	if err = mask.settled(n, doc); err != nil {
		return nil, err
	}
	if err = n.spanning(doc, values); err != nil {
		return nil, err
	}
	var edits []edit
	for _, v := range values {
		if v.kind != jsontext.KindString {
			continue
		}
		var more []edit
		switch content, unquoteErr := jsontext.AppendUnquote(nil, v.raw); {
		case unquoteErr != nil:
			return nil, errWire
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

// settled sends the document to the text path when a saved value touching
// structure exists and the text path would mask anything in this layer: it
// may match across quotes (a percent spelling, say) where string-by-string
// masking cannot, so only the text path's result is f7a8f05's. The layer is
// checked in the pieces between its number tokens, found by position at
// every depth: numbers are pass 2's, nothing is detected from one, and no
// byte of the request is replaced for the check. The check registers
// nothing and claims no notice.
func (mask textMask) settled(n *numberIndex, doc string) error {
	m, err := n.saved()
	if err != nil || !m.structural {
		return err
	}
	numbers, err := numberEdits(doc, func(string) (string, error) { return "-", nil })
	if err != nil {
		return err
	}
	pieces := make([]string, 0, len(numbers)+1)
	at := 0
	for _, number := range numbers {
		pieces = append(pieces, doc[at:number.start])
		at = number.end
	}
	found, err := mask.detects(append(pieces, doc[at:]))
	if err != nil || !found {
		return err
	}
	return errTextPath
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
	back, unquoteErr := jsontext.AppendUnquote(nil, candidate)
	if unquoteErr == nil && string(back) == walked {
		return []edit{{candidate, v.start, v.end}}, nil
	}
	if unquoteErr == nil {
		keep, keepErr := mask.keepsSource(decoded, walked, string(back))
		if keepErr != nil || keep {
			return []edit{{candidate, v.start, v.end}}, keepErr
		}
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

// keepsSource reports whether a string's source scan should stand. Masking
// a serialized document as text re-encodes it, which can merge names the
// caller repeated; f7a8f05 keeps the source scan then. It stands when it
// keeps the structure and nothing in it still matches.
func (mask textMask) keepsSource(decoded, walked, scanned string) (bool, error) {
	if sameStructure(decoded, walked, false) || !sameStructure(decoded, scanned, false) {
		return false, nil
	}
	rescanned, err := mask.scan(scanned)
	return err == nil && rescanned == scanned, err
}

func (mask textMask) handleString(handle string, v scalar) ([]edit, error) {
	quoted, err := quote(handle)
	if err != nil {
		return nil, err
	}
	return []edit{{quoted, v.start, v.end}}, nil
}

// spanning checks saved values against the source bytes of a document
// layer. A value touching structure sends the document to the text path. A
// value inside one string or number is handled with it. Any other value
// mixes data with structure and cannot be masked without changing the
// document: refuse it.
func (n *numberIndex) spanning(doc string, values []scalar) error {
	m, err := n.saved()
	if err != nil {
		return err
	}
	hits, err := m.find(doc, true)
	if err != nil {
		return err
	}
	for _, hit := range hits {
		if structural(hit.value) {
			return errTextPath
		}
		if !inside(hit, values) {
			return errWire
		}
	}
	return nil
}

func structural(value string) bool {
	return strings.ContainsAny(value, `"[]{}:,`) ||
		!strings.ContainsFunc(value, func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) })
}

// inside reports whether a hit lies inside one string's content or one
// number.
func inside(hit escapedMatch, values []scalar) bool {
	for _, v := range values {
		start, end := v.start, v.end
		switch v.kind {
		case jsontext.KindString:
			start, end = start+1, end-1
		case jsontext.KindNumber:
		case jsontext.KindInvalid, jsontext.KindNull, jsontext.KindFalse, jsontext.KindTrue,
			jsontext.KindBeginObject, jsontext.KindEndObject, jsontext.KindBeginArray, jsontext.KindEndArray:
			continue
		}
		if start <= hit.start && hit.end <= end {
			return true
		}
	}
	return false
}
