package proxy_test

import (
	"encoding/json"
	"encoding/json/jsontext"
	"regexp"
	"slices"
	"strconv"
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

// comparison compares head's forwarded values with f7a8f05's, serialized
// documents parsed. Head may hold a saved number's handle in place of that
// number or of the neutral number, and may keep a number where f7a8f05 shows
// a handle it discovered itself (numbered past the saved values): nothing is
// ever detected from a number.
type comparison struct {
	numbers map[string]string
	saved   int
}

func (c comparison) same(got, want any) bool {
	switch w := want.(type) {
	case json.Number:
		return c.number(got, w)
	case string:
		if g, ok := got.(string); ok {
			return c.text(g, w)
		}
		_, isNumber := got.(json.Number)
		return isNumber && c.discovered(w)
	case []any:
		g, ok := got.([]any)
		return ok && c.items(g, w)
	case map[string]any:
		g, ok := got.(map[string]any)
		return ok && len(g) == len(w) && c.members(g, w)
	default:
		return got == want
	}
}

var handleNumber = regexp.MustCompile(`^⟦[A-Z]+:#(\d+)⟧$`)

func (c comparison) discovered(handle string) bool {
	if handle == found {
		return true
	}
	m := handleNumber.FindStringSubmatch(handle)
	if len(m) != 2 {
		return false
	}
	n, err := strconv.Atoi(m[1])
	return err == nil && n >= c.saved
}

func (c comparison) number(got any, want json.Number) bool {
	if g, ok := got.(json.Number); ok {
		return g == want || want == cardTwin && g == unsavedCard
	}
	g, ok := got.(string)
	if !ok {
		return false
	}
	// The neutral number stands only where the request held a saved number,
	// and the card twin where it held the unsaved card number; head may show
	// any handle the store has for either, and for the card number itself
	// (registered from text earlier in the conversation, which the twin
	// never sent).
	if string(want) == neutral || string(want) == cardTwin || string(want) == unsavedCard {
		return g == found || handleNumber.MatchString(g)
	}
	return c.numbers[string(want)] == g
}

func (c comparison) items(got, want []any) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range want {
		if !c.same(got[i], want[i]) {
			return false
		}
	}
	return true
}

// text compares two strings, parsing serialized documents and taking their
// notice lines as a set.
func (c comparison) text(got, want string) bool {
	// The twin spells the unsaved card number one digit off everywhere,
	// caller text included.
	want = strings.ReplaceAll(want, cardTwin, unsavedCard)
	if got == want {
		return true
	}
	got, want = foundHandles(got, c.saved), foundHandles(want, c.saved)
	gotDoc, gotRest := splitNotices(got)
	wantDoc, wantRest := splitNotices(want)
	if !sameLines(gotDoc, gotRest, wantRest) {
		return false
	}
	return gotDoc == wantDoc || isDoc(gotDoc) && isDoc(wantDoc) && c.same(decodeAny(gotDoc), decodeAny(wantDoc))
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

// members pairs every wanted member with its own got member; a name may
// differ the way a value may, since names hold serialized documents too.
func (c comparison) members(got, want map[string]any) bool {
	used := make(map[string]bool)
	for name, item := range want {
		paired := false
		for other, value := range got {
			if !used[other] && c.same(other, name) && c.same(value, item) {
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
