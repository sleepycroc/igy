package proxy

import (
	"encoding/json/jsontext"
	"strings"

	"github.com/sleepycroc/igy/internal/detect"
)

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
	for i, v := range values {
		if v.kind != jsontext.KindString {
			continue
		}
		var more []edit
		switch content, unquoteErr := jsontext.AppendUnquote(nil, v.raw); {
		case unquoteErr != nil:
			return nil, errWire
		case i > 0 && passwordPair(doc, values[i-1], v):
			// A password string is opaque even when its contents parse as
			// a numeric document. Numeric siblings remain outside this scan.
			more, err = mask.passwordMember(doc[values[i-1].start:v.start], v, string(content))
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

// Only a colon between consecutive strings makes them a name/value pair.
func passwordPair(doc string, prev, value scalar) bool {
	return prev.kind == jsontext.KindString && strings.Trim(doc[prev.end:value.start], jsonSpace) == ":" &&
		detect.IsPasswordMember(doc[prev.start:value.start])
}

// Scan only this member, never a sibling number. Use the decoded spelling
// so the same string in native metadata is protected on the second pass.
func (mask textMask) passwordMember(prefix string, v scalar, decoded string) ([]edit, error) {
	// The original string path sees the decoded content as its own input.
	// An outer PW must not take ownership before that path handles an
	// assignment such as API_KEY=... or another existing credential.
	if len(detect.Candidates(decoded, detect.Options{})) != 0 {
		return mask.stringToken(v, decoded)
	}
	literal, err := quote(decoded)
	if err != nil {
		return nil, err
	}
	masked, err := mask.scan(prefix + literal)
	if err != nil {
		return nil, err
	}
	if value, ok := strings.CutPrefix(masked, prefix); ok && len(value) > 2 && handle(value[1:len(value)-1]) {
		return []edit{{value, v.start, v.end}}, nil
	}
	return mask.stringToken(v, decoded)
}
