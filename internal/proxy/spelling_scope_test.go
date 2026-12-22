package proxy_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

// #54 R10-1: force a collision in a label rather than waiting for a
// random ID to contain the alias. Replayed and newly emitted handles must
// both be opaque, without hiding an adjacent occurrence in caller text.
func TestSpellingOutsideHandles(t *testing.T) {
	f := setup(t)
	entry := vault.Entry{Type: token.KEY, Value: `"zeta"`, Label: "zeta"}
	owner, err := f.v.GetOrCreate(t.Context(), entry)
	require.NoError(t, err)
	require.Contains(t, owner, "zeta_")
	entry.Value = "zeta"
	second, err := f.v.GetOrCreate(t.Context(), entry)
	require.NoError(t, err)
	require.Equal(t, owner, second)
	x := exchange{path: resp, mode: "restore", reply: `{}`}
	requireSent(t, []string{"test " + owner + " here"}, f.sends(x, "test zeta here"))
	requireSent(t, []string{owner + " and " + owner + " here"}, f.sends(x, owner+" and zeta here"))
	f.refuses(x, owner+" and %7Aeta here")
}

// R10-2: protocol, string notices and content blocks are not caller bytes.
func TestSpellingOutsideInjectedText(t *testing.T) {
	for _, word := range []string{"verbatim", "masked"} {
		t.Run(word, func(t *testing.T) {
			f := setup(t)
			for _, value := range []string{`"` + word + `"`, word} {
				_, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.KEY, Value: value})
				require.NoError(t, err)
			}
			for _, body := range []string{
				`{"messages":[{"role":"user","content":"hello ann@example.invalid"}]}`,
				`{"messages":[{"role":"user","content":[{"type":"text","text":"hello ann@example.invalid"}]}]}`,
			} {
				sent, _ := f.post(exchange{path: anth, reply: `{}`, body: body})
				require.Contains(t, sent, "hello ⟦EMAIL:")
				require.NotContains(t, sent, "ann@example.invalid")
				require.Contains(t, sent, word)
			}
			f.refuses(exchange{path: anth, mode: "restore"}, "[igy] "+word)
		})
	}
}

// R10-3: original, normalized and digits-only windows cannot consume
// an added-spelling budget. The empty vault is covered by the first row.
func TestNoAddedSpellingNoDecodeBudget(t *testing.T) {
	text := "sample %" + strings.Repeat("25", 400) + "41"
	cfg := wireConfig(t)
	for _, values := range [][][2]string{
		nil, {{"KEY", `"sampleKey"`}}, {{"PHONE", "1-202-555-0175"}, {"PHONE", "12025550175"}},
	} {
		group := wireGroup{Mode: "restore", Values: values, Rows: []wireCase{{Path: resp, Input: userBody(t, resp, text)}}}
		wire := group.capture(t, cfg)[0]
		require.NotEmpty(t, wire)
		requireSent(t, []string{text}, userTexts(t, resp, wire))
	}
}

// R10-4: the masked digits are in prose, not the untouched record.
func TestSpellingLossIsRecordLocal(t *testing.T) {
	const record = `["\ud800",12025550175]`
	spellingCase(t, token.PHONE, []string{"+12025550175"}, func(t *testing.T, f *fixture, x exchange, owner string) {
		const prose = "call +12025550175 today"
		masked := "call " + owner + " today"
		got := f.sends(x, record+"\n"+prose, prose+"\n"+record)
		requireSent(t, []string{record + "\n" + masked, masked + "\n" + record}, got)
		quoted := mustJSON(t, record)
		requireSent(t, []string{quoted + "\n" + masked}, f.sends(x, quoted+"\n"+prose))
		// The strict reader already recognized this record on #49. Its
		// enclosing-scan decision remains unchanged.
		f.refuses(x, `{"n":"[12025550175]","n":2,"x":"ok"}`+"\n"+prose)
	})
}

// R10 shadow10: replacing a whole registered string is not the same as
// inserting an unquoted handle for the number inside its array.
func TestWholeSpellingInTolerantRecord(t *testing.T) {
	f := setup(t)
	_, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: "42"})
	require.NoError(t, err)
	h, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: "[42]"})
	require.NoError(t, err)
	const doc = `{"n":"[42]","n":2,"x":"\ud800"}`
	x := exchange{path: resp, reply: `{}`}
	requireSent(t, []string{strings.Replace(doc, "[42]", h, 1)}, f.sends(x, doc))
}
