package proxy_test

import (
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"slices"
	"strings"
)

func decodeAny(s string) any {
	var v any
	d := json.NewDecoder(strings.NewReader(s))
	d.UseNumber()
	if d.Decode(&v) != nil {
		return s
	}
	return v
}

func isDoc(s string) bool {
	body := strings.TrimLeft(s, " \t\r\n")
	return body != "" && (body[0] == '{' || body[0] == '[') &&
		jsontext.Value(s).IsValid(jsontext.AllowDuplicateNames(true))
}

func splitNotices(s string) (string, string) {
	if i := strings.Index(s, "\n[igy] "); i >= 0 {
		return s[:i], s[i:]
	}
	return s, ""
}

// holdsNumber reports whether a saved number is left as a number anywhere,
// serialized documents included.
func holdsNumber(v any, numbers map[string]string) bool {
	switch t := v.(type) {
	case json.Number:
		_, saved := numbers[string(t)]
		return saved
	case string:
		doc, _ := splitNotices(t)
		return isDoc(doc) && holdsNumber(decodeAny(doc), numbers)
	case []any:
		return slices.ContainsFunc(t, func(item any) bool { return holdsNumber(item, numbers) })
	case map[string]any:
		for _, item := range t {
			if holdsNumber(item, numbers) {
				return true
			}
		}
	}
	return false
}

// sameUpTo compares two forwarded values, serialized documents parsed, where
// got may hold a saved number's handle in place of that number or of the
// neutral number.
func sameUpTo(got, want any, numbers map[string]string) bool {
	switch w := want.(type) {
	case json.Number:
		return sameNumber(got, w, numbers)
	case string:
		g, ok := got.(string)
		return ok && sameText(g, w, numbers)
	case []any:
		g, ok := got.([]any)
		return ok && sameItems(g, w, numbers)
	case map[string]any:
		g, ok := got.(map[string]any)
		return ok && len(g) == len(w) && sameMembers(g, w, numbers)
	default:
		return got == want
	}
}

func sameNumber(got any, want json.Number, numbers map[string]string) bool {
	if g, ok := got.(json.Number); ok {
		return g == want
	}
	g, ok := got.(string)
	if !ok {
		return false
	}
	for literal, handle := range numbers {
		if handle == g && (string(want) == literal || string(want) == neutral) {
			return true
		}
	}
	return false
}

func sameItems(got, want []any, numbers map[string]string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range want {
		if !sameUpTo(got[i], want[i], numbers) {
			return false
		}
	}
	return true
}

// sameText compares two strings, parsing serialized documents and taking
// their notice lines as a set.
func sameText(got, want string, numbers map[string]string) bool {
	if got == want {
		return true
	}
	gotDoc, gotRest := splitNotices(got)
	wantDoc, wantRest := splitNotices(want)
	if !sameLines(gotRest, wantRest) {
		return false
	}
	return gotDoc == wantDoc || isDoc(gotDoc) && isDoc(wantDoc) &&
		sameUpTo(decodeAny(gotDoc), decodeAny(wantDoc), numbers)
}

// sameLines compares notice lines as a set: head masks a document string by
// string, so its lines can come in another order than f7a8f05's.
func sameLines(got, want string) bool {
	a, b := strings.Split(got, "\n"), strings.Split(want, "\n")
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

// sameMembers pairs every wanted member with its own got member; a name may
// differ the way a value may, since names hold serialized documents too.
func sameMembers(got, want map[string]any, numbers map[string]string) bool {
	used := make(map[string]bool)
	for name, item := range want {
		paired := false
		for other, value := range got {
			if !used[other] && sameUpTo(other, name, numbers) && sameUpTo(value, item, numbers) {
				used[other], paired = true, true
				break
			}
		}
		if !paired {
			return false
		}
	}
	return true
}

// messageShape is the shape of every generated message's content and
// meta, as a sorted list: structure, literals, the number of distinct names
// per object and nested documents, in values and in names, with member
// order, scalar values and notices ignored.
func messageShape(body string) string {
	var shapes []string
	for _, message := range generated(decodeAny(body)) {
		content, _ := splitNotices(fmt.Sprint(message["content"]))
		meta, err := json.Marshal(message["meta"])
		if err != nil {
			return "invalid"
		}
		shapes = append(shapes, skeleton(content)+"|"+skeleton(string(meta)))
	}
	slices.Sort(shapes)
	return strings.Join(shapes, ";")
}

func generated(v any) []map[string]any {
	var found []map[string]any
	switch t := v.(type) {
	case map[string]any:
		if _, ok := t["meta"]; ok {
			return []map[string]any{t}
		}
		for _, item := range t {
			found = append(found, generated(item)...)
		}
	case []any:
		for _, item := range t {
			found = append(found, generated(item)...)
		}
	}
	return found
}

func skeleton(doc string) string {
	if !isDoc(doc) {
		return "v"
	}
	out, err := skeletonValue(jsontext.NewDecoder(strings.NewReader(doc), jsontext.AllowDuplicateNames(true)))
	if err != nil {
		return "invalid"
	}
	return out
}

func skeletonValue(d *jsontext.Decoder) (string, error) {
	tok, err := d.ReadToken()
	if err != nil {
		return "", err
	}
	switch tok.Kind() {
	case jsontext.KindBeginArray, jsontext.KindBeginObject:
		return skeletonContainer(d, tok.Kind() == jsontext.KindBeginObject)
	case jsontext.KindString:
		if text := tok.String(); isDoc(text) {
			return "(" + skeleton(text) + ")", nil
		}
		return "v", nil
	case jsontext.KindNumber:
		return "v", nil
	case jsontext.KindInvalid, jsontext.KindNull, jsontext.KindFalse, jsontext.KindTrue,
		jsontext.KindEndObject, jsontext.KindEndArray:
	}
	return tok.Kind().String(), nil
}

func skeletonContainer(d *jsontext.Decoder, object bool) (string, error) {
	names := make(map[string]bool)
	var members []string
	for d.PeekKind() != jsontext.KindEndArray && d.PeekKind() != jsontext.KindEndObject {
		prefix := ""
		if object {
			name, err := d.ReadToken()
			if err != nil {
				return "", err
			}
			names[name.String()] = true
			if isDoc(name.String()) {
				prefix = "(" + skeleton(name.String()) + "):"
			}
		}
		member, err := skeletonValue(d)
		if err != nil {
			return "", err
		}
		members = append(members, prefix+member)
	}
	if _, err := d.ReadToken(); err != nil {
		return "", err
	}
	if !object {
		return "[" + strings.Join(members, ",") + "]", nil
	}
	slices.Sort(members)
	return fmt.Sprintf("{%d:%s}", len(names), strings.Join(members, ",")), nil
}
