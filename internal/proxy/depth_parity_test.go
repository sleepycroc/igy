package proxy_test

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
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
			head := group.wire(group.Inputs)
			head.checkVault = true
			for j, got := range head.capture(t, cfg) {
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

// unchanged reports whether every generated message reached the provider
// exactly as sent.
func unchanged(in, got string) bool {
	sent, forwarded := generated(decodeAny(in)), generated(decodeAny(got))
	if len(sent) != len(forwarded) {
		return false
	}
	for i := range sent {
		if fmt.Sprint(sent[i]["content"]) != fmt.Sprint(forwarded[i]["content"]) {
			return false
		}
	}
	return true
}

// keptCallerText checks caller text against f7a8f05's body, or against its
// twin's when f7a8f05 refused the request itself.
func keptCallerText(in, got, base, twin string, saved int) error {
	switch {
	case base != "":
		return callerTextKept(in, got, base, saved)
	case twin != "":
		return callerTextKept(in, got, twin, saved)
	}
	return nil
}

// brokeDocument reports whether f7a8f05's forwarded body lost the request's
// structure (a member dropped, a nested document made invalid).
func brokeDocument(in, base string) bool {
	return structureKept(in, base, true) != nil
}

// refusal names why head may refuse where f7a8f05 forwarded base, if it may.
func refusal(in, base string, numbers map[string]string) (string, error) {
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

// verdict names the class of one head outcome, or why it is not allowed.
func (d depthGroup) verdict(j int, got string) (string, error) {
	in, base := d.Inputs[j], d.Base[j]
	if got == "" {
		return refusal(in, base, savedNumbers(d.Values))
	}
	if err := structureKept(in, got, got == base); err != nil {
		return "", err
	}
	if got == base {
		return "byte-identical", nil
	}
	return d.forwarded(j, got)
}

// forwarded names the class of a forwarded body that differs from f7a8f05's.
func (d depthGroup) forwarded(j int, got string) (string, error) {
	in, base, twin := d.Inputs[j], d.Base[j], d.BaseTwin[j]
	numbers := savedNumbers(d.Values)
	compare := comparison{numbers, len(d.Values)}
	if err := keptCallerText(in, got, base, twin, len(d.Values)); err != nil {
		return "", err
	}
	if base == "" && twin == "" && unchanged(in, got) && !holdsNumber(decodeAny(got), numbers) && savedText(got, d.Values) == "" {
		return "forwarded unchanged where f7a8f05 refused", nil
	}
	if base != "" && compare.same(decodeAny(got), decodeAny(base)) {
		return "saved numbers made handles", nil
	}
	if twin != "" && compare.same(decodeAny(got), decodeAny(twin)) {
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
