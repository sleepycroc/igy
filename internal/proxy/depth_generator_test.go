package proxy_test

import (
	"encoding/json/jsontext"
	"fmt"
	"math/rand/v2"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/sleepycroc/igy/internal/proxy"
)

var depthValues = [][][2]string{
	nil,
	{{"PW", `fake\u0041Breeze`}},
	{{"PW", `fake\/Breeze`}},
	{{"PW", `\u0034\u0032`}},
	{{"PW", "fakeBreeze"}},
	{{"PW", "42"}},
	{{"CARD", "4111 1111 1111 1111"}},
	{{"PW", `""`}},
	{{"PW", "["}},
	{{"PW", ","}},
	{{"PW", `":`}},
	{{"PW", " "}},
	{{"PW", "fakeBreeze"}, {"PW", "42"}, {"PW", `""`}},
	{{"PW", `fake\u0041Breeze`}, {"PW", "42"}},
	{{"PW", `"fakeBreeze"`}},
	{{"PW", `"fakeBreeze"`}, {"PW", "fakeBreeze"}},
	{{"PW", "0]"}},
	{{"PW", "fake,Breeze"}},
	{{"PW", "0"}, {"PW", "fake,Breeze"}},
	{{"PW", "[42]"}},
	{{"PW", " [42]"}},
	{{"PW", "[42]\n"}},
	{{"PW", "\t[42] "}},
	{{"PW", ` {"a":1}`}},
	// A saved bare PHONE number in records beside saved strings.
	{{"PHONE", "378282246310005"}, {"PW", "fakeBreeze"}},
	{{"PHONE", "1701011000000"}, {"PW", "fakeBreeze"}},
}

var (
	depthTexts = []string{
		"fakeBreeze", "%66akeBreeze", `fake\u0041Breeze`, `fake\\u0041Breeze`, `fake\/Breeze`, `fake\\/Breeze`,
		"", "x", `\u0034\u0032`, "[§42§]", "call 42 now", "a,b", "fake,Breeze",
		" [§42§] ", "[§42§]\\n", "new@example.invalid", " [§42§]", "\\t[§42§] ",
	}
	depthNames = []string{
		"a", "b", "n", "", "42", "password", "card", "[§42§]", `[\"42\"]`, "fakeBreeze", "%66akeBreeze", `fake\u0041Breeze`,
		`\u0066akeBreeze`, `\"fakeBreeze\"`,
	}
)

type depthGen struct {
	rng     *rand.Rand
	numbers []string
}

func (g depthGen) pick(from []string) string { return from[g.rng.IntN(len(from))] }

// container writes an array or object of scalars and nested containers;
// object names are drawn without repeats.
func (g depthGen) container(depth int) string {
	n := 1 + g.rng.IntN(3)
	items := make([]string, n)
	for i := range items {
		switch pick := g.rng.IntN(7); {
		case pick < 3:
			items[i] = "§" + g.pick(g.numbers) + "§"
		case pick < 5:
			items[i] = `"` + g.pick(depthTexts) + `"`
		case pick == 5 || depth > 1:
			items[i] = g.pick([]string{"true", "null", "false"})
		default:
			items[i] = g.container(depth + 1)
		}
	}
	if g.rng.IntN(2) == 0 {
		return "[" + strings.Join(items, ",") + "]"
	}
	names := slices.Clone(depthNames)
	g.rng.Shuffle(len(names), func(i, j int) { names[i], names[j] = names[j], names[i] })
	for i := range items {
		items[i] = `"` + names[i] + `":` + items[i]
	}
	return "{" + strings.Join(items, ",") + "}"
}

// document nests a container one to four layers deep in serialized strings.
// Number tokens are written §literal§, which every layer quotes unchanged,
// so render can spell them for the request and for its twin.
func (g depthGen) document() string { return g.nest(g.container(0)) }

// colliding is an object whose names fakeBreeze and %66akeBreeze are
// distinct but mask alike, beside one random member, nested like any
// document.
func (g depthGen) colliding() string {
	names := []string{"fakeBreeze", "%66akeBreeze", `\u0066akeBreeze`, `\"fakeBreeze\"`}
	g.rng.Shuffle(len(names), func(i, j int) { names[i], names[j] = names[j], names[i] })
	return g.nest(`{"` + names[0] + `":§` + g.pick(g.numbers) + `§,"` + names[1] + `":` + g.container(1) +
		`,"` + names[2] + `":§` + g.pick(g.numbers) + `§}`)
}

func (g depthGen) nest(doc string) string {
	for range g.rng.IntN(4) {
		doc = fmt.Sprintf(`{%q:%s,"n":§%s§}`, g.pick(depthNames[:3]), jsonQuote(doc), g.pick(g.numbers))
	}
	return doc
}

// jsonQuote quotes generated text, which the fixed lists keep valid UTF-8.
func jsonQuote(s string) string {
	quoted, err := jsontext.AppendQuote(nil, s)
	if err != nil {
		panic(err)
	}
	return string(quoted)
}

// depthRequest sends one document as a message's content and native meta,
// or several as sibling messages without meta (their names may repeat).
func depthRequest(docs ...string) string {
	msgs := make([]string, len(docs))
	for i, doc := range docs {
		meta := "null"
		if len(docs) == 1 {
			meta = doc
		}
		msgs[i] = `{"role":"user","content":` + jsonQuote(doc) + `,"meta":` + meta + `}`
	}
	list := strings.Join(msgs, ",")
	return `{"model":"fake","messages":[` + list + `],"input":[` + list + `]}`
}

// large writes an array of thousands of numbers, nested like any document.
func (g depthGen) large() string {
	items := make([]string, 2048)
	for i := range items {
		items[i] = "§" + g.pick(g.numbers) + "§"
	}
	return g.nest("[" + strings.Join(items, ",") + "]")
}

// mimic pairs a document with caller text that starts with it and ends in
// "[igy]" lines (any text, or exactly igy's own notice lines), in either
// order; that text must reach the provider as sent.
func (g depthGen) mimic(doc string) []string {
	text := doc + "\n[igy] hello"
	if g.rng.IntN(2) == 0 {
		text = doc + "\n[igy] masked: password in model-bound text -> ⟦PW:abcde⟧\n[igy] token info: ⟦PW:abcde⟧ = password"
	}
	if g.rng.IntN(2) == 0 {
		return []string{doc, text}
	}
	return []string{text, doc}
}

// siblings pairs a document with its respelling, in either order. With
// fakeBreeze saved both mask to the same text, though the respelling may
// repeat names the original kept distinct.
func (g depthGen) siblings(doc string) []string {
	respelled := strings.ReplaceAll(doc, "%66akeBreeze", "fakeBreeze")
	if g.rng.IntN(2) == 0 {
		return []string{doc, respelled}
	}
	return []string{respelled, doc}
}

// mixedRecord is a record holding a saved number beside a string masking
// also changes, as JSON Lines, a standalone quoted string or a serialized
// member of a document.
func (g depthGen) mixedRecord(number string, values [][2]string) string {
	beside := g.pick([]string{`"fakeBreeze"`, `"new@example.invalid"`, jsonQuote(values[0][1])})
	record := "[§" + number + "§," + beside + "]"
	switch g.rng.IntN(3) {
	case 0:
		return record + "\n[§2§]"
	case 1:
		return jsonQuote(record)
	default:
		return g.nest(`{"a":` + jsonQuote(record+"\n[§2§]") + `,"n":§7§}`)
	}
}

// savedNumbers maps each saved number literal to its normalized handle.
func savedNumbers(values [][2]string) map[string]string {
	out := make(map[string]string)
	for i, v := range values {
		digits := strings.ReplaceAll(v[1], " ", "")
		if _, err := strconv.ParseUint(digits, 10, 64); err == nil {
			out[digits] = fmt.Sprintf("⟦%s:#%d⟧", v[0], i)
		}
	}
	return out
}

func depthGroups() []depthGroup {
	g := depthGen{rng: rand.New(rand.NewPCG(49, 12))}
	groups := make([]depthGroup, 0, 6*len(depthValues))
	for _, values := range depthValues {
		numbers := savedNumbers(values)
		// 4111111111111111 is a valid card number, saved only with CARD:
		// unsaved, nothing may be detected from it.
		g.numbers = []string{"42", "43", "7", "-0", "1.5e3", "2E-03", unsavedCard}
		var phone string
		if values != nil && values[0][0] == "PHONE" {
			phone = values[0][1]
			g.numbers = append(g.numbers, phone)
		}
		for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
			for _, path := range []string{anth, chat, resp} {
				group := depthGroup{Mode: mode, Values: values, Path: path}
				for row := range 16 {
					doc := g.document()
					if row == 11 {
						// Row 10 again: a request after a refused one must
						// see the vault as if the refusal never happened.
						group.Inputs = append(group.Inputs, group.Inputs[10])
						group.Twins = append(group.Twins, group.Twins[10])
						continue
					}
					docs := g.rowDocs(row, doc, phone, values)
					inputs, twins := make([]string, len(docs)), make([]string, len(docs))
					for k, doc := range docs {
						inputs[k], twins[k] = render(doc, nil), render(doc, numbers)
					}
					group.Inputs = append(group.Inputs, depthRequest(inputs...))
					group.Twins = append(group.Twins, depthRequest(twins...))
				}
				groups = append(groups, group)
			}
		}
	}
	return groups
}

// rowDocs picks what one row sends, starting from a random document.
func (g depthGen) rowDocs(row int, doc, phone string, values [][2]string) []string {
	switch {
	case row == 8 && g.rng.IntN(3) == 0:
		// A whole value with whitespace of its own, or the caller's,
		// around it.
		return []string{g.pick([]string{" [§42§]", "[§42§]\n", "\t[§42§] ", "  [§42§]", ` {"a":1}`, `  {"a":1} `})}
	case row == 8:
		return []string{g.pick([]string{" ", "\n", "\t "}) + doc + g.pick([]string{"", " ", "\n"})}
	case row == 9:
		return []string{g.large()}
	case row >= 14:
		return g.siblings(g.colliding())
	case row >= 4 && row <= 7 && phone != "":
		// Two messages: a record is not a native member.
		return []string{g.mixedRecord(phone, values), doc}
	case row == 13:
		return g.mimic(doc)
	case row == 12:
		return g.siblings(doc)
	}
	return []string{doc}
}

var numberMark = regexp.MustCompile(`§([^§]+)§`)

// render spells every marked number. For a twin (saved non-nil) a saved
// number becomes the neutral number and the unsaved card number a twin
// f7a8f05 does not detect: f7a8f05 detects from numbers, head never does.
func render(doc string, saved map[string]string) string {
	return numberMark.ReplaceAllStringFunc(doc, func(mark string) string {
		literal := strings.Trim(mark, "§")
		if _, ok := saved[literal]; ok {
			return neutral
		}
		if saved != nil && literal == unsavedCard {
			return cardTwin
		}
		return literal
	})
}

// unsavedCard is a valid card number; cardTwin, one digit off, is not.
const unsavedCard, cardTwin = "4111111111111111", "4111111111111112"
