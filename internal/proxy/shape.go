package proxy

import (
	"encoding/json/jsontext"
	"slices"
	"strconv"
	"strings"
)

// shapeOf is what masking must keep of a document: its structure, literals
// and nested documents (in values and in names), and the number of
// distinct names in each object,
// so two names made equal show. Member order is left out (the text path
// re-encodes documents), and so are the values of strings and numbers (a
// saved number becomes a quoted handle).
func shapeOf(doc string) string {
	if !isDocument(doc) {
		return "v"
	}
	shape, err := valueShape(jsontext.NewDecoder(strings.NewReader(doc), duplicates))
	if err != nil {
		return ""
	}
	return shape
}

func valueShape(d *jsontext.Decoder) (string, error) {
	tok, err := d.ReadToken()
	if err != nil {
		return "", errWire
	}
	switch kind := tok.Kind(); kind {
	case jsontext.KindBeginArray, jsontext.KindBeginObject:
		return containerShape(d, kind == jsontext.KindBeginObject)
	case jsontext.KindString:
		if text := tok.String(); isDocument(text) {
			return "(" + shapeOf(text) + ")", nil
		}
		return "v", nil
	case jsontext.KindNumber:
		return "v", nil
	case jsontext.KindNull, jsontext.KindFalse, jsontext.KindTrue:
		return kind.String(), nil
	case jsontext.KindInvalid, jsontext.KindEndObject, jsontext.KindEndArray:
	}
	return "", errWire
}

func containerShape(d *jsontext.Decoder, object bool) (string, error) {
	names := make(map[string]bool)
	var members []string
	for d.PeekKind() != jsontext.KindEndArray && d.PeekKind() != jsontext.KindEndObject {
		prefix := ""
		if object {
			name, err := d.ReadToken()
			if err != nil {
				return "", errWire
			}
			names[name.String()] = true
			if isDocument(name.String()) {
				prefix = "(" + shapeOf(name.String()) + "):"
			}
		}
		member, err := valueShape(d)
		if err != nil {
			return "", err
		}
		members = append(members, prefix+member)
	}
	if _, err := d.ReadToken(); err != nil {
		return "", errWire
	}
	if !object {
		return "[" + strings.Join(members, ",") + "]", nil
	}
	slices.Sort(members)
	return "{" + strconv.Itoa(len(names)) + ":" + strings.Join(members, ",") + "}", nil
}
