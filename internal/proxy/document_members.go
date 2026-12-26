package proxy

import "encoding/json/jsontext"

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
