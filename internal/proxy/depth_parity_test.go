package proxy_test

import (
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/proxy"
)

// depthGroup is one fixed-seed conversation with f7a8f05's outcome for each
// request and for its twin whose saved numbers are replaced by an unsaved
// one. An empty outcome is a refusal. Regenerate the stored outcomes by
// running this test on an f7a8f05 tree with IGY_DEPTH_BASELINE set to the
// output path.
type depthGroup struct {
	Mode                          proxy.Mode
	Values                        [][2]string
	Path                          string
	Inputs, Twins, Base, BaseTwin []string
}

const neutral = "8"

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
}

var (
	depthTexts = []string{
		"fakeBreeze", "%66akeBreeze", `fake\u0041Breeze`, `fake\\u0041Breeze`, `fake\/Breeze`, `fake\\/Breeze`,
		"", "x", `\u0034\u0032`, "[§42§]", "call 42 now", "a,b",
	}
	depthNames = []string{
		"a", "b", "n", "", "42", "[§42§]", `[\"42\"]`, "fakeBreeze", "%66akeBreeze", `fake\u0041Breeze`,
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

// mimic pairs a document with caller text that starts with it and ends in
// an "[igy]" line, in either order; that text must reach the provider as
// sent.
func (g depthGen) mimic(doc string) []string {
	text := doc + "\n[igy] hello"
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
		g.numbers = []string{"42", "43", "7", "-0", "1.5e3", "2E-03"}
		if _, card := numbers["4111111111111111"]; card {
			g.numbers = append(g.numbers, "4111111111111111")
		}
		for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
			for _, path := range []string{anth, chat, resp} {
				group := depthGroup{Mode: mode, Values: values, Path: path}
				for row := range 16 {
					docs := []string{g.document()}
					switch {
					case row >= 14:
						docs = g.siblings(g.colliding())
					case row == 13:
						docs = g.mimic(docs[0])
					case row == 12:
						docs = g.siblings(docs[0])
					}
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

var numberMark = regexp.MustCompile(`§([^§]+)§`)

// render spells every marked number; a saved one becomes the neutral number.
func render(doc string, saved map[string]string) string {
	return numberMark.ReplaceAllStringFunc(doc, func(mark string) string {
		literal := strings.Trim(mark, "§")
		if _, ok := saved[literal]; ok {
			return neutral
		}
		return literal
	})
}

func (d depthGroup) wire(inputs []string) wireGroup {
	rows := make([]wireCase, len(inputs))
	for i, input := range inputs {
		rows[i] = wireCase{Path: d.Path, Input: input}
	}
	return wireGroup{Mode: d.Mode, Values: d.Values, Rows: rows}
}

// Every generated request either matches f7a8f05 up to saved numbers made
// handles (against the request or its neutral twin), or is refused where
// f7a8f05 refused, leaked a saved number or broke the document; a
// forwarded request always keeps the input's shape.
func TestDocumentDepthParity(t *testing.T) {
	groups := depthGroups()
	cfg := wireConfig(t)
	if out := os.Getenv("IGY_DEPTH_BASELINE"); out != "" {
		for i := range groups {
			groups[i].Base = groups[i].wire(groups[i].Inputs).capture(t, cfg)
			groups[i].BaseTwin = groups[i].wire(groups[i].Twins).capture(t, cfg)
		}
		data, err := json.MarshalIndent(groups, "", " ")
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(out, data, 0o600))
		return
	}
	data, err := os.ReadFile("testdata/document-depth.json")
	require.NoError(t, err)
	var stored []depthGroup
	require.NoError(t, json.Unmarshal(data, &stored))
	require.Len(t, stored, len(groups))
	var mu sync.Mutex
	classes := make(map[string]int)
	t.Cleanup(func() {
		for _, class := range slices.Sorted(maps.Keys(classes)) {
			t.Logf("%6d %s", classes[class], class)
		}
	})
	for i, group := range groups {
		require.Equal(t, group.Inputs, stored[i].Inputs)
		require.Equal(t, group.Twins, stored[i].Twins)
		// Groups go value set by value set, six mode and API pairs each; the
		// default run keeps one pair per value set, rotating.
		if !fullCorpus && i%6 != i/6%6 {
			continue
		}
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			t.Parallel()
			for j, got := range group.wire(group.Inputs).capture(t, cfg) {
				class, verdictErr := stored[i].verdict(j, got)
				require.NoError(t, verdictErr, group.Inputs[j])
				mu.Lock()
				classes[class]++
				mu.Unlock()
			}
		})
	}
}

// savedText returns a saved value that appears, in any serialized layer
// of a forwarded body, as text. Values touching JSON structure and number
// literals are left to the other checks.
func savedText(body string, values [][2]string) string {
	for _, v := range values {
		if strings.ContainsAny(v[1], `"[]{}:,`) || strings.Trim(v[1], "0123456789 ") == "" {
			continue
		}
		if inLayers(body, v[1]) {
			return v[1]
		}
	}
	return ""
}

// brokeDocument reports whether f7a8f05's forwarded body lost the request's
// structure (a member dropped, a nested document made invalid).
func brokeDocument(in, base string) bool {
	return structureKept(in, base, true) != nil
}

// verdict names the class of one head outcome, or why it is not allowed.
func (d depthGroup) verdict(j int, got string) (string, error) {
	in, base, twin := d.Inputs[j], d.Base[j], d.BaseTwin[j]
	numbers := savedNumbers(d.Values)
	if got == "" {
		broke := brokeDocument(in, base)
		switch {
		case base == "":
			return "refused as f7a8f05", nil
		case holdsNumber(decodeAny(base), numbers):
			return "refused; f7a8f05 leaked a saved number", nil
		case broke:
			return "refused; f7a8f05 broke the document", nil
		}
		return "", fmt.Errorf("refused; f7a8f05 forwarded %s", base)
	}
	if err := structureKept(in, got, got == base); err != nil {
		return "", err
	}
	if got == base {
		return "byte-identical", nil
	}
	if base != "" && sameUpTo(decodeAny(got), decodeAny(base), numbers) {
		return "saved numbers made handles", nil
	}
	if twin != "" && sameUpTo(decodeAny(got), decodeAny(twin), numbers) {
		return "saved numbers made handles (neutral twin)", nil
	}
	if base != "" && structureKept(in, base, true) != nil {
		if leaked := savedText(got, d.Values); leaked != "" {
			return "", fmt.Errorf("saved value %q forwarded: %s", leaked, got)
		}
		return "structure kept where f7a8f05 broke the document", nil
	}
	return "", fmt.Errorf("differs from f7a8f05 %q / twin %q: %s", base, twin, got)
}
