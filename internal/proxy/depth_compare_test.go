package proxy_test

import (
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"regexp"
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

// splitNotices separates the notice lines igy appends from the text before
// them. Only igy's own kinds of line count: a caller's "[igy] hello" is text.
func splitNotices(s string) (string, string) {
	lines := strings.Split(s, "\n")
	end := len(lines)
	for end > 1 && slices.ContainsFunc([]string{"masked: ", "token info: ", "restored: ", "blocked: "},
		func(kind string) bool { return strings.HasPrefix(lines[end-1], "[igy] "+kind) }) {
		end--
	}
	if end == len(lines) {
		return s, ""
	}
	return strings.Join(lines[:end], "\n"), "\n" + strings.Join(lines[end:], "\n")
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
	if !sameLines(gotDoc, gotRest, wantRest) {
		return false
	}
	return gotDoc == wantDoc || isDoc(gotDoc) && isDoc(wantDoc) &&
		sameUpTo(decodeAny(gotDoc), decodeAny(wantDoc), numbers)
}

// sameLines compares notice lines as a set: head masks a document string by
// string, so its lines can come in another order than f7a8f05's. f7a8f05
// also claims notices in scans whose result it discards; a line of its own
// may be missing only when its handle appears nowhere in head's text.
func sameLines(gotText, got, want string) bool {
	have := strings.Split(got, "\n")
	for _, line := range have {
		if !slices.Contains(strings.Split(want, "\n"), line) {
			return false
		}
	}
	for _, line := range strings.Split(want, "\n") {
		if !slices.Contains(have, line) && slices.ContainsFunc(handleIn.FindAllString(line, -1),
			func(h string) bool { return strings.Contains(gotText, h) }) {
			return false
		}
	}
	return true
}

var handleIn = regexp.MustCompile(`⟦[A-Z]+:[^⟦⟧]+⟧`)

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

// structureKept checks every generated message of a forwarded body against
// the request: a serialized document must parse as it did, with each object's
// members paired one to one so that names are equal after masking exactly
// when they were equal before, arrays as long, literals the same and numbers
// kept or made handles. A document holding numbers keeps its member order
// unless reorderable is set; f7a8f05 and the text path re-encode documents,
// and Go re-encodes native meta, so those are paired in any order.
func structureKept(in, out string, reorderable bool) error {
	sent, got := generated(decodeAny(in)), generated(decodeAny(out))
	if len(sent) != len(got) {
		return fmt.Errorf("%d generated messages, %d forwarded", len(sent), len(got))
	}
	for i := range sent {
		before, _ := splitNotices(fmt.Sprint(sent[i]["content"]))
		after, _ := splitNotices(fmt.Sprint(got[i]["content"]))
		if isDoc(before) && !textKept(before, after, !reorderable) {
			return fmt.Errorf("message %d content changed structure: %s", i, after)
		}
		metaIn, errIn := json.Marshal(sent[i]["meta"])
		metaOut, errOut := json.Marshal(got[i]["meta"])
		if errIn != nil || errOut != nil || !textKept(string(metaIn), string(metaOut), false) {
			return fmt.Errorf("message %d meta changed structure: %s", i, metaOut)
		}
	}
	return nil
}

func carries(m map[string]any) bool {
	_, ok := m["meta"]
	return ok
}

// generated lists the messages carrying "meta" in "messages" and "input"
// order.
func generated(v any) []map[string]any {
	body, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	var found []map[string]any
	for _, key := range []string{"messages", "input"} {
		list, isList := body[key].([]any)
		if !isList {
			continue
		}
		for _, item := range list {
			if m, isObject := item.(map[string]any); isObject && carries(m) {
				found = append(found, m)
			}
		}
	}
	return found
}

var handlePattern = regexp.MustCompile(`^⟦[A-Z]+:[^⟦⟧]+⟧$`)

// node is a parsed JSON value with member order and repeated names kept.
type node struct {
	text  string
	keys  []string
	items []node
	kind  jsontext.Kind
}

func parseNode(doc string) (node, bool) {
	if !isDoc(doc) {
		return node{}, false
	}
	n, err := readNode(jsontext.NewDecoder(strings.NewReader(doc), jsontext.AllowDuplicateNames(true)))
	return n, err == nil
}

func readNode(d *jsontext.Decoder) (node, error) {
	tok, err := d.ReadToken()
	if err != nil {
		return node{}, err
	}
	n := node{kind: tok.Kind(), text: tok.String()}
	for n.kind == '{' || n.kind == '[' {
		if k := d.PeekKind(); k == '}' || k == ']' {
			_, err = d.ReadToken()
			return n, err
		}
		if n.kind == '{' {
			key, keyErr := d.ReadToken()
			if keyErr != nil {
				return node{}, keyErr
			}
			n.keys = append(n.keys, key.String())
		}
		item, itemErr := readNode(d)
		if itemErr != nil {
			return node{}, itemErr
		}
		n.items = append(n.items, item)
	}
	return n, nil
}

// textKept: free text may change; a serialized document must still parse as
// one of the same structure or be a whole handle.
func textKept(before, after string, ordered bool) bool {
	if !isDoc(before) || handlePattern.MatchString(after) {
		return true
	}
	x, okX := parseNode(before)
	y, okY := parseNode(after)
	return okX && okY && nodeKept(x, y, ordered && hasNumber(before))
}

func nodeKept(x, y node, ordered bool) bool {
	switch {
	case x.kind == '0':
		return y.kind == '0' && x.text == y.text || y.kind == '"' && handlePattern.MatchString(y.text)
	case x.kind == '"':
		return y.kind == '"' && textKept(x.text, y.text, ordered)
	case x.kind != y.kind || len(x.items) != len(y.items):
		return false
	case x.kind == '[':
		for i := range x.items {
			if !nodeKept(x.items[i], y.items[i], ordered) {
				return false
			}
		}
	case x.kind == '{':
		return membersKept(x, y, ordered, nil)
	}
	return true
}

// membersKept pairs x's members after pairing (pairing[i] is the member of
// y taken by x's member i), trying every free member of y unless ordered.
func membersKept(x, y node, ordered bool, pairing []int) bool {
	i := len(pairing)
	if i == len(x.items) {
		return true
	}
	for j := range y.items {
		if slices.Contains(pairing, j) || ordered && j != i || !textKept(x.keys[i], y.keys[j], ordered) ||
			!nodeKept(x.items[i], y.items[j], ordered) {
			continue
		}
		consistent := true
		for k, taken := range pairing {
			consistent = consistent && (x.keys[k] == x.keys[i]) == (y.keys[taken] == y.keys[j])
		}
		if consistent && membersKept(x, y, ordered, append(slices.Clone(pairing), j)) {
			return true
		}
	}
	return false
}
