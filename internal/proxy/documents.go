package proxy

import (
	"encoding/json/jsontext"
	"sort"
	"strings"
)

// numericDocument reports whether a string's entire content is a JSON
// object or array holding a number token, directly or in a string member
// that is such a document itself.
func (n *numberIndex) numericDocument(s string) bool {
	body := strings.TrimLeft(s, " \t\r\n")
	if n == nil || body == "" || (body[0] != '{' && body[0] != '[') || !jsontext.Value(s).IsValid() {
		return false
	}
	d := jsontext.NewDecoder(strings.NewReader(s))
	for {
		switch d.PeekKind() {
		case 0:
			return false
		case '0':
			return true
		case '"':
			raw, err := d.ReadValue()
			if err != nil {
				return false
			}
			inner, err := jsontext.AppendUnquote(nil, raw)
			if err == nil && n.numericDocument(string(inner)) {
				return true
			}
		default:
			if _, err := d.ReadToken(); err != nil {
				return false
			}
		}
	}
}

// documentValue masks one model-bound string. Strings without a numeric
// document keep the text path unchanged. A numeric document is walked as a
// tree instead: saved numbers become quoted handles, strings are masked one
// by one, and only changed scalars are spliced back at their offsets, so
// structure, whitespace, escapes and other literals stay as sent.
func (mask textMask) documentValue(n *numberIndex, s string) (string, error) {
	if !n.numericDocument(s) {
		return mask.text(s)
	}
	d := jsontext.NewDecoder(strings.NewReader(s))
	var out strings.Builder
	var scalars []interval
	copied := 0
	for {
		kind := d.PeekKind()
		if kind == 0 {
			break
		}
		switch kind {
		case '0', '"':
		case 't', 'f', 'n':
			// A literal cannot become a string, so a saved one is refused.
			literal, err := d.ReadValue()
			if err != nil || n.exact(string(literal)) != "" {
				return "", errWire
			}
			end := int(d.InputOffset())
			scalars = append(scalars, interval{end - len(literal), end})
			continue
		default:
			if _, err := d.ReadToken(); err != nil {
				return "", errWire
			}
			continue
		}
		raw, err := d.ReadValue()
		if err != nil {
			return "", errWire
		}
		end := int(d.InputOffset())
		start := end - len(raw)
		var safe string
		if kind == '0' {
			scalars = append(scalars, interval{start, end})
			saved, ok := n.lookup(string(raw))
			if !ok {
				continue
			}
			if safe, err = saved.mask(mask.text); err != nil {
				return "", err
			}
		} else {
			scalars = append(scalars, interval{start + 1, end - 1})
			inner, unquoteErr := jsontext.AppendUnquote(nil, raw)
			if unquoteErr != nil {
				return "", errWire
			}
			if safe, err = mask.documentValue(n, string(inner)); err != nil {
				return "", err
			}
			if safe == string(inner) {
				continue
			}
		}
		quoted, err := jsontext.AppendQuote(nil, safe)
		if err != nil {
			return "", errWire
		}
		out.WriteString(s[copied:start])
		out.Write(quoted)
		copied = end
	}
	if err := n.withinScalars(s, scalars); err != nil {
		return "", err
	}
	if copied == 0 {
		return s, nil
	}
	out.WriteString(s[copied:])
	// A masked member name can collide with another member of its object.
	if result := out.String(); jsontext.Value(result).IsValid() {
		return result, nil
	}
	return "", errWire
}

type interval struct{ start, end int }

// A saved value spanning several tokens, or including a string's quotes,
// cannot be masked without changing the document's structure. Values
// inside one scalar are masked with it or, inside a number, left alone.
func (n *numberIndex) withinScalars(doc string, scalars []interval) error {
	m, err := n.saved()
	if err != nil {
		return err
	}
	hits, err := m.find(doc, true)
	if err != nil {
		return err
	}
	for _, hit := range hits {
		i := sort.Search(len(scalars), func(i int) bool { return scalars[i].end >= hit.end })
		if i == len(scalars) || scalars[i].start > hit.start {
			return errWire
		}
	}
	return nil
}
