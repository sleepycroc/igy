package engine

import (
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"net/url"
	"strings"

	"github.com/sleepycroc/igy/internal/exitcheck"
)

// ErrSpellingBreaksDocument refuses a text where masking another accepted
// spelling would change the structure of JSON in it.
var ErrSpellingBreaksDocument = errors.New("engine: masking a saved spelling would change a JSON document")

type region struct{ before, after string }

// Masking edits spans in place, so records and tokens correspond in order.
// Bound repeated reads of nested or overlapping candidates and fail closed.
func keepsDocuments(text, masked string) bool {
	budget := 64*(len(text)+len(masked)) + 1<<16
	r := region{text, masked}
	if !r.kept(&budget) {
		return false
	}
	// Also check fragments written as JSON escapes outside a JSON string.
	if strings.Contains(text, `\`) {
		r = region{decoded(text), decoded(masked)}
		return r.kept(&budget)
	}
	return true
}

func decoded(text string) string {
	for view := range exitcheck.DecodedViews(text) {
		text = view
	}
	return text
}

func (r region) kept(budget *int) bool {
	if r.before == r.after {
		return true
	}
	// A scan can also be the plain content of a single string token on
	// the proxy's numeric-document path. A bare decimal there is data,
	// unlike a complete record in a delimited stream or a decoded value.
	if strings.ContainsAny(r.before, `{["`) && json.Valid([]byte(r.before)) {
		return r.document(budget)
	}
	if !r.records(budget) {
		return false
	}
	// Decode fields independently: an unrelated invalid percent escape
	// must not invalidate a well-formed neighbouring field.
	if strings.Contains(r.before, "=") {
		after := r.after
		for field := range strings.SplitSeq(r.before, "&") {
			var next string
			next, after, _ = strings.Cut(after, "&")
			if _, value, ok := strings.Cut(field, "="); ok {
				_, masked, _ := strings.Cut(next, "=")
				v := region{value, masked}
				if !v.record(budget) {
					return false
				}
			}
		}
	}
	return r.encoded(budget)
}

// Test each intermediate layer, including form '+' spaces, before decoding
// further. The output may no longer need any escapes at this layer.
func (r region) encoded(budget *int) bool {
	if r.before == r.after || !strings.ContainsAny(r.before, "%+") {
		return true
	}
	for _, unescape := range []func(string) (string, error){url.PathUnescape, url.QueryUnescape} {
		before, err := unescape(r.before)
		if err != nil || before == r.before {
			continue
		}
		after, err := unescape(r.after)
		if err != nil || !(region{before, after}).decodedValue(budget) {
			return false
		}
		if !strings.Contains(r.before, "+") {
			break
		}
	}
	return true
}

func (r region) decodedValue(budget *int) bool {
	if json.Valid([]byte(r.before)) {
		return r.document(budget)
	}
	return r.kept(budget)
}

func (r region) records(budget *int) bool {
	*budget -= len(r.before) + len(r.after)
	if *budget < 0 {
		return false
	}
	if strings.ContainsAny(r.before, "\r\n") {
		after := strings.ReplaceAll(r.after, "\r", "\n")
		for line := range strings.SplitSeq(strings.ReplaceAll(r.before, "\r", "\n"), "\n") {
			var next string
			next, after, _ = strings.Cut(after, "\n")
			if !(region{line, next}).record(budget) {
				return false
			}
		}
	}
	return r.inline(budget)
}

func (r region) record(budget *int) bool {
	if json.Valid([]byte(r.before)) {
		return r.document(budget)
	}
	return r.encoded(budget)
}

func (r region) document(budget *int) bool {
	if r.before == r.after {
		return true
	}
	*budget -= len(r.before) + len(r.after)
	return *budget >= 0 && json.Valid([]byte(r.after)) && r.sameTokens(budget)
}

// In prose, read the longest JSON value at a brace, bracket or quote.
func nextDocument(text string, budget *int) (string, string) {
	for *budget >= 0 {
		start := strings.IndexAny(text, `{["`)
		if start < 0 {
			break
		}
		text = text[start:]
		dec := newDocumentDecoder(text)
		_, err := dec.ReadValue()
		end := int(dec.InputOffset())
		*budget -= end + 1
		if err == nil {
			return text[:end], text[end:]
		}
		text = text[1:]
	}
	return "", ""
}

func (r region) inline(budget *int) bool {
	before, after := r.before, r.after
	for *budget >= 0 {
		var doc region
		doc.before, before = nextDocument(before, budget)
		doc.after, after = nextDocument(after, budget)
		if doc.before == "" || doc.after == "" {
			return doc.before == doc.after && *budget >= 0
		}
		if !doc.sameTokens(budget) {
			return false
		}
	}
	return false
}

// Assign each decoded name its first occurrence in this object. A repeated
// name must repeat in the same positions on both sides of the edit.
type memberNames struct{ in, out map[string]int64 }

func (m memberNames) keeps(s region, index int64) bool {
	if m.in[s.before] != m.out[s.after] {
		return false
	}
	if m.in[s.before] == 0 {
		m.in[s.before], m.out[s.after] = index, index
	}
	return true
}

type objectStack []memberNames

func (stack objectStack) keepsString(in *jsontext.Decoder, s region, budget *int) bool {
	kind, length := in.StackIndex(in.StackDepth())
	if kind == jsontext.KindBeginObject && length%2 == 1 && !stack[len(stack)-1].keeps(s, length) {
		return false
	}
	return s.decodedValue(budget)
}

// Compare complete, parsed documents without materializing a last-wins map.
func (r region) sameTokens(budget *int) bool {
	in, out := newDocumentDecoder(r.before), newDocumentDecoder(r.after)
	var objects objectStack
	for {
		a, errA := in.ReadToken()
		b, errB := out.ReadToken()
		if errA != nil || errB != nil || a.Kind() != b.Kind() {
			return false
		}
		switch a.Kind() {
		case jsontext.KindBeginObject:
			objects = append(objects, memberNames{map[string]int64{}, map[string]int64{}})
		case jsontext.KindEndObject:
			objects = objects[:len(objects)-1]
		case jsontext.KindString:
			if !objects.keepsString(in, region{a.String(), b.String()}, budget) {
				return false
			}
		case jsontext.KindNumber:
			if a.String() != b.String() {
				return false
			}
		case jsontext.KindInvalid, jsontext.KindNull, jsontext.KindFalse, jsontext.KindTrue,
			jsontext.KindBeginArray, jsontext.KindEndArray:
		}
		if in.StackDepth() == 0 {
			return true
		}
	}
}

func newDocumentDecoder(text string) *jsontext.Decoder {
	return jsontext.NewDecoder(strings.NewReader(text),
		jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))
}
