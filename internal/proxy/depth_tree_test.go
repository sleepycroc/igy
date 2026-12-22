package proxy_test

import (
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// structureKept checks every generated message of a forwarded body against
// the request: a serialized document must parse as it did, with each object's
// members paired one to one so that names are equal after masking exactly
// when they were equal before, arrays as long, literals the same and numbers
// kept or made handles. A document holding numbers keeps its member order
// unless reorderable is set; f7a8f05 and the text path re-encode documents,
// and Go re-encodes native meta, so those are paired in any order. Text that
// is not a document is compared with f7a8f05's by callerTextKept.
func structureKept(in, out string, reorderable bool) error {
	sent, got := generated(decodeAny(in)), generated(decodeAny(out))
	if len(sent) != len(got) {
		return fmt.Errorf("%d generated messages, %d forwarded", len(sent), len(got))
	}
	for i := range sent {
		before := fmt.Sprint(sent[i]["content"])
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

// callerTextKept requires every generated message whose content is not a
// document to reach the provider exactly as in want, f7a8f05's body (or its
// twin's): igy edits caller text only where the text path does. Handles of
// values found in the conversation (numbered from saved on), and the notice
// lines naming them, compare as one placeholder: f7a8f05 also registers
// values from numbers, which shifts its numbering and can decide the type
// a later detection resolves to. In caller text every handle, saved ones
// included, compares as that placeholder: which entry masks the same bytes
// depends on what f7a8f05 registered from numbers earlier.
func callerTextKept(in, got, want string) error {
	sent, mine, theirs := generated(decodeAny(in)), generated(decodeAny(got)), generated(decodeAny(want))
	for i := range sent {
		if isDoc(fmt.Sprint(sent[i]["content"])) || i >= len(mine) || i >= len(theirs) {
			continue
		}
		a := callerForm(fmt.Sprint(mine[i]["content"]))
		if b := callerForm(fmt.Sprint(theirs[i]["content"])); a != b {
			return fmt.Errorf("message %d caller text %q, f7a8f05 %q", i, a, b)
		}
	}
	return nil
}

var numberedHandle = regexp.MustCompile(`⟦([A-Z]+):#(\d+)⟧`)

func foundHandles(s string, saved int) string {
	s = numberedHandle.ReplaceAllStringFunc(s, func(h string) string {
		m := numberedHandle.FindStringSubmatch(h)
		if n, err := strconv.Atoi(m[2]); err == nil && n >= saved {
			return found
		}
		return h
	})
	return foundNotice.ReplaceAllString(s, "[igy] masked: found")
}

// found stands for any handle of a value found in the conversation.
const found = "⟦found⟧"

var foundNotice = regexp.MustCompile(`(?m)^\[igy\] (masked|token info): .*⟦found⟧.*$`)

// callerForm normalizes caller text for comparison with f7a8f05's. Every
// handle is a found placeholder, and the unsaved card number, its twin and
// any such placeholder are one value: head never detects a number of a JSON
// record in caller text, where f7a8f05 may have masked it; the notices
// naming found values go with them.
func callerForm(s string) string {
	s = foundHandles(s, 0)
	for _, card := range []string{unsavedCard, cardTwin, found} {
		s = strings.ReplaceAll(s, card, "§card§")
	}
	lines := strings.Split(s, "\n")
	return strings.Join(slices.DeleteFunc(lines, func(line string) bool { return line == "[igy] masked: found" }), "\n")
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

// textKept: free text may change only by masking (the result holds a
// handle); a serialized document must still parse as one of the same
// structure or be a whole handle, keeping the whitespace around it.
func textKept(before, after string, ordered bool) bool {
	if !isDoc(before) {
		return before == after || strings.Contains(after, "⟦")
	}
	if paddedHandle(before, after) {
		return true
	}
	x, okX := parseNode(before)
	y, okY := parseNode(after)
	return okX && okY && nodeKept(x, y, ordered && hasNumber(before))
}

// paddedHandle reports whether after is one handle for before with only
// whitespace around it, all of it before's: the handle may also consume
// whitespace that belongs to the saved value it replaced.
func paddedHandle(before, after string) bool {
	const space = " \t\r\n"
	lead := func(s string) string { return s[:len(s)-len(strings.TrimLeft(s, space))] }
	trail := func(s string) string { return s[len(strings.TrimRight(s, space)):] }
	return handlePattern.MatchString(strings.Trim(after, space)) &&
		strings.HasPrefix(lead(before), lead(after)) && strings.HasSuffix(trail(before), trail(after))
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
