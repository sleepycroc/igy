//go:build e2e && differential && (darwin || linux)

package e2e_test

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/token"
)

type nestedCase struct {
	input, masked, original, prefix, value string
	depth                                  int
}

func TestNestedOriginalCoverage(t *testing.T) {
	base, head := os.Getenv("IGY_BASELINE"), os.Getenv("IGY_CANDIDATE")
	require.True(t, filepath.IsAbs(base) && filepath.IsAbs(head))
	require.NotEqual(t, base, head)
	cases, values := nestedCorpus()
	lines := make([]string, len(cases))
	for i, c := range cases {
		lines[i] = c.input
	}
	for _, mode := range []string{"restore", "mask-only"} {
		for _, route := range []string{"/v1/messages", "/v1/chat/completions", "/v1/responses"} {
			t.Run(mode+route, func(t *testing.T) {
				deliver := func(binary string, forbidden ...string) (sandbox, [][]string) {
					s := sandbox{binary, t.TempDir(), t.TempDir()}
					s.run(t, "", "init")
					s.run(t, "Jane Sample", "add", "--type", "NAME")
					return s, proxyCorpus(t, s, mode, route, lines, 2, forbidden...)
				}
				_, before := deliver(base)
				s, after := deliver(head, values...)
				for pass := range after {
					checkNestedDelivery(t, s, cases, before[pass], after[pass], pass)
				}
				require.Equal(t, after[0], after[1])
			})
		}
	}
}

func nestedCorpus() ([]nestedCase, []string) {
	rng := rand.New(rand.NewPCG(61, 7))
	cases := []nestedCase{{input: `folder C:\src`, masked: `folder C:\src`, original: `folder C:\src`}}
	values := make([]string, 0, 11)
	for _, v := range []struct{ prefix, value, mark string }{
		{"use ", "USER@example.org", "@"},
		{"API_KEY=", "foo_BarDemo12", "_"},
		{"API_KEY=", "u0041_BarDemo12", "_"},
		{"DB_PASSWORD=", "night_secret123", "_"},
		{"DB_PASSWORD=", "tab_secret123", "_"},
		{"DB_PASSWORD=", "bob_secret123", "_"},
		{"DB_PASSWORD=", "red_secret123", "_"},
		{"use ", "010-1234-5678", "-"},
		{"use ", "4111-1111-1111-1111", "-"},
		{"use ", "900101-1234567", "-"},
		{"use ", "Jane Sample", " "},
	} {
		values = append(values, v.value)
		use := v.prefix + v.value
		cases = append(cases, nestedCase{input: use, original: use, masked: v.prefix + "~", value: v.value})
		middle := strings.Replace(v.value, v.mark, fmt.Sprintf(`\u%04x`, v.mark[0]), 1)
		both := fmt.Sprintf(`\u%04x`, middle[0]) + middle[1:]
		for depth := range 5 {
			for _, prefix := range []string{"", "INFO "} {
				for _, spelling := range []string{middle, both, v.value} {
					cases = append(cases, randomDocument(rng, depth, prefix, spelling, v.value))
				}
			}
		}
	}
	return cases, values
}

func randomDocument(rng *rand.Rand, depth int, prefix, spelling, value string) nestedCase {
	lefts := []string{`\`, "/", ":", "_", "-", ".", `\temp\`, `\u0041\`}
	rights := []string{"_backup", ".txt", "-copy", `\next`, "/next", ":end"}
	left, right := lefts[rng.IntN(len(lefts))], rights[rng.IntN(len(rights))]
	// Without a word suffix, e.g. x-USER@example.org is itself a
	// different, longer address when the document is parsed.
	if strings.Contains(value, "@") {
		right = "_backup" + right
	}
	template := `open C:\Users\x` + left + "~" + right + " now"
	if depth == 0 {
		// Exercise the plain R6-1 witness for every kind as well.
		template = `open C:\Users\x\~_backup now`
	}
	if depth > 0 {
		template = fmt.Sprintf(`{"path":%q,"tag":"λ-%d"}`, template, rng.IntN(1000))
	}
	bare := rng.IntN(2) == 0
	// The transport can escape a character multiple ways. Keep the
	// original document and the wire spelling as separate oracles.
	wrap := func(replacement string) string {
		s := strings.Replace(template, "~", replacement, 1)
		for i := 1; i < depth; i++ {
			if bare {
				s = fmt.Sprintf("%q", s)
			} else {
				s = fmt.Sprintf(`{"data":%q,"ok":true}`, s)
			}
		}
		return prefix + s
	}
	return nestedCase{wrap(spelling), wrap("~"), wrap(value), prefix, value, depth}
}

func checkNestedDelivery(t *testing.T, s sandbox, cases []nestedCase, before, after []string, pass int) {
	t.Helper()
	require.Len(t, before, len(cases))
	require.Len(t, after, len(cases))
	handles := make(map[string]string)
	originals := make([]string, len(cases))
	for i, c := range cases {
		originals[i] = c.original
		spans := token.Scan(after[i])
		require.GreaterOrEqual(t, len(spans), len(token.Scan(before[i])), "pass %d: %s", pass, c.input)
		if c.value != "" {
			require.Len(t, spans, 1, "pass %d: %s", pass, c.input)
			require.NoError(t, spans[0].Err)
			if handles[c.value] == "" {
				handles[c.value] = after[i][spans[0].Start:spans[0].End]
			}
		}
		checkLayers(t, c, before[i], after[i])
		require.Equal(t, strings.Replace(c.masked, "~", handles[c.value], 1), after[i], "pass %d: %s", pass, c.input)
	}
	command := "echo " + strings.Join(after, "\n")
	payload := fmt.Sprintf(`{"sessionId":"qa","event":{"type":"tool_call","toolName":"bash",`+
		`"toolCallId":"pass%d","input":{"command":%q}}}`, pass, command)
	var restored struct {
		Command string
		Block   bool
	}
	require.NoError(t, json.Unmarshal([]byte(s.run(t, payload, "hook", "omo", "tool_call")), &restored))
	require.False(t, restored.Block)
	require.Equal(t, "echo "+strings.Join(originals, "\n"), restored.Command)
}

func checkLayers(t *testing.T, c nestedCase, baseline, line string) {
	t.Helper()
	baseline = strings.TrimPrefix(baseline, c.prefix)
	text := strings.TrimPrefix(line, c.prefix)
	for depth := c.depth; depth > 0; depth-- {
		require.NotContains(t, text, c.value)
		next, shape, err := unpackLayer(text)
		require.NoError(t, err, "depth %d: %s", depth, c.input)
		previous, reference, baseErr := unpackLayer(baseline)
		if baseErr == nil {
			require.Equal(t, reference, shape, "depth %d: %s", depth, c.input)
		}
		text, baseline = next, previous
	}
	if c.value != "" {
		require.NotContains(t, text, c.value)
		require.Len(t, token.Scan(text), 1)
	}
}

// Keep every key and sibling, replacing only the child being compared.
func unpackLayer(text string) (string, map[string]any, error) {
	if strings.HasPrefix(text, `"`) {
		var child string
		err := json.Unmarshal([]byte(text), &child)
		return child, nil, err
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(text), &obj); err != nil {
		return "", nil, err
	}
	for _, key := range []string{"data", "path"} {
		if child, ok := obj[key].(string); ok {
			obj[key] = nil
			return child, obj, nil
		}
	}
	return "", nil, fmt.Errorf("missing string child: %s", text)
}
