package proxy_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/proxy"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

// Review 6 W1 and W3: brackets, braces, quotes and percent escapes are part
// of a saved string, never delimiters for a separate number layer.
func TestWholeStringMasking(t *testing.T) {
	for _, tc := range []struct{ saved, input, want string }{
		{"fake[]breeze", "fake[]breeze", "%s"},
		{"fake{}breeze", "fake{}breeze", "%s"},
		{`fake["abc"]breeze`, `fake["abc"]breeze`, "%s"},
		{`"FakeAlphaBay"`, `"FakeAlphaBay"`, "%s"},
		{"fakePencil", "value=%66akePencil", "value=%s"},
	} {
		for _, path := range []string{anth, chat, resp} {
			t.Run(path+"/"+tc.input, func(t *testing.T) {
				f := setup(t)
				h, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: tc.saved})
				require.NoError(t, err)
				require.Equal(t, fmt.Sprintf(tc.want, h), forwarded(t, f, path, tc.input))
			})
		}
	}
}

// Review 6 W2: discovery sees the entire assignment, not a bracket-split part.
func TestDiscoveryKeepsEntireAssignment(t *testing.T) {
	for _, tc := range []struct{ name, value string }{
		{"PASSWORD", "[]FakeGamma345xyz"},
		{"API_KEY", "{}FakeDelta345xyz"},
		{"PASSWORD", "Alpha[]BetaFake"},
	} {
		for _, path := range []string{anth, chat, resp} {
			t.Run(path+"/"+tc.value, func(t *testing.T) {
				f := setup(t)
				got := forwarded(t, f, path, tc.name+`="`+tc.value+`"`)
				spans := token.Scan(got)
				require.Len(t, spans, 1)
				h := token.Format(spans[0].Token)
				require.Equal(t, tc.name+`="`+h+`"`, got)
				r, err := f.v.Resolve(t.Context(), h)
				require.NoError(t, err)
				require.Equal(t, tc.value, r.Value)
			})
		}
	}
}

// Review 6 W4: a preceding empty container must not change how a serialized
// document is edited. Only the complete saved number becomes a JSON string.
func TestSerializedNumberAfterEmptySibling(t *testing.T) {
	for _, path := range []string{anth, chat, resp} {
		t.Run(path, func(t *testing.T) {
			f := setup(t)
			h, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: "82376149"})
			require.NoError(t, err)
			for doc, want := range map[string]string{
				`[[], 82376149]`:                  `[[], "` + h + `"]`,
				`{"a":{},"b":82376149}`:           `{"a":{},"b":"` + h + `"}`,
				`{"a":[],"b":82376149.00e+2}`:     `{"a":[],"b":82376149.00e+2}`,
				`[[],` + "\t" + `82376149.00e+2]`: `[[],` + "\t" + `82376149.00e+2]`,
			} {
				require.Equal(t, want, forwarded(t, f, path, doc))
			}
		})
	}
}

// Review 6 W5: an opaque PHONE/CARD/RRN registration has no numeric alias,
// and digits failing the type's validator are no alias either.
func TestInvalidAliasesLeaveNumbersAlone(t *testing.T) {
	for _, tc := range []struct {
		kind          token.Type
		saved, number string
	}{
		{token.PHONE, "80--80", "8080"},
		{token.CARD, "(8080)", "8080"},
		{token.RRN, "80--80", "8080"},
		{token.CARD, "4111-1111-1111-1112", "4111111111111112"},
		{token.RRN, "900101-1000007", "9001011000007"},
	} {
		t.Run(string(tc.kind)+tc.saved, func(t *testing.T) {
			f := setup(t)
			_, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: tc.kind, Value: tc.saved})
			require.NoError(t, err)
			body := strings.ReplaceAll(`{"input":"{\"port\":N}","meta":{"port":N}}`, "N", tc.number)
			sent, _ := f.post(exchange{path: resp, body: body, reply: `{}`})
			require.Contains(t, sent, `"port":`+tc.number)
			require.Contains(t, sent, `\"port\":`+tc.number)
		})
	}
}

// A saved value spanning several tokens of a serialized document cannot be
// replaced without changing its structure, so the request is refused.
func TestSavedValueAcrossTokensRefused(t *testing.T) {
	for saved, doc := range map[string]string{
		"17,true": "[17,true]",
		`1,"ab"`:  `[1,"ab"]`,
		`"x":5`:   `{"x":5}`,
		"5]":      `{"a":[5]}`,
	} {
		t.Run(saved, func(t *testing.T) {
			f := setup(t)
			_, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: saved})
			require.NoError(t, err)
			f.refused(exchange{path: resp, mode: proxy.Restore, body: fmt.Sprintf(`{"input":%q}`, doc)})
		})
	}
}
