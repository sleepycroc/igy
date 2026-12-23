package proxy_test

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/proxy"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

// Review 18: a saved number only a detector finds (the bare spelling of a
// saved PHONE) inside a JSON Lines record, a standalone quoted record or a
// tool result's inline record is refused, as on f7a8f05, never forwarded in
// a record its bare handle broke, and the vault is unchanged. A lone
// document still gets the quoted handle.
func TestSavedNumberInRecordRefused(t *testing.T) {
	const number = "378282246310005"
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		for _, path := range []string{anth, chat, resp} {
			t.Run(fmt.Sprint(mode, path), func(t *testing.T) {
				f := setup(t)
				h, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PHONE, Value: "378-282-246310005"})
				require.NoError(t, err)
				_, err = f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PHONE, Value: number})
				require.NoError(t, err)
				for _, body := range []string{
					userMessages(t, "["+number+"]\n[2]"),
					userMessages(t, "[2]\n["+number+"]"),
					userMessages(t, `"[`+number+`]"`),
					toolResult(t, path, `INFO {"n":`+number+`} done`),
				} {
					before := vaultState(t, f.cfg.Paths.VaultDB)
					f.refused(exchange{mode: mode, path: path, body: body})
					require.Equal(t, before, vaultState(t, f.cfg.Paths.VaultDB), body)
				}
				sent, _ := f.post(exchange{mode: mode, path: path, body: userMessages(t, "["+number+"]"), reply: `{}`})
				require.Equal(t, []string{`["` + h + `"]`}, userContents(t, sent))
			})
		}
	}
}

// Review 19: the same records are refused when something else in them is
// masked too (the number's own dashed spelling, a saved PW, a new e-mail),
// and when a second record of the text is masked; nothing from the number
// is registered. Records without a saved number still forward.
func TestSavedNumberInMixedRecordRefused(t *testing.T) {
	const number = "378282246310005"
	names := `{"ann@example.invalid":1,"bob@example.invalid":"x"`
	// Inline records exist only in tool results, so there a quoted line can
	// hold one. Refusals leave the vault unchanged, so one vault serves every
	// case in order.
	cases := []struct {
		text   string
		refuse bool
		in     int
	}{
		{"INFO [" + number + `,"fakeBreeze"] done`, true, inResults},
		{"[" + number + `,"378-282-246310005"]` + "\n[2]", true, inResults | inUsers},
		{"[" + number + `,"ann@example.invalid"]` + "\n[2]", true, inResults | inUsers},
		{`"[` + number + `,\"fakeBreeze\"]"`, true, inResults | inUsers},
		{`{"d":"[` + number + `,\"fakeBreeze\"]"}` + "\n" + `{ "ann\u0040example.invalid" : 1, "bob@example.invalid" : "x" }`, true, inResults | inUsers},
		{`{"d":"[` + number + `]"}` + "\n" + `{"ann\u0040example.invalid":1,"bob@example.invalid":"x"}`, true, inResults | inUsers},
		{`["\ud800",` + number + `]` + "\n[2]", true, inResults | inUsers},
		{`"[\"\\ud800\",` + number + `]"` + "\nann@example.invalid", true, inResults | inUsers},
		{names + "}\n" + `{"n":2}`, false, inResults | inUsers},
		{names + `,"\u0061nn@example.invalid":null}` + "\n" + `{"n":2}`, false, inResults | inUsers},
		{names + `,"k":"\ud800"}` + "\n" + `{"n":2}`, false, inResults | inUsers},
		// Review 22: text the strict decoder rejects holds no number to lose.
		{`"\ud800"` + "\nann@example.invalid", false, inResults | inUsers},
		{`"\udc00 tail"` + "\nann@example.invalid", false, inResults | inUsers},
		{"ann@example.invalid\n" + `"\ud800"`, false, inResults | inUsers},
		{`"\ud800 x"` + "\nmy pw is fakeBreeze", false, inResults | inUsers},
		{`"\x"` + "\nann@example.invalid", false, inResults | inUsers},
		// Review 23: a string that only starts like a document is prose.
		{`"[` + number + `] and \ud800"` + "\nann@example.invalid", false, inUsers},
		{`"[` + number + `] then some prose"` + "\nann@example.invalid", false, inUsers},
		{`[1,"x"] note: ann@example.invalid`, false, inResults | inUsers},
	}
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		for _, path := range []string{anth, chat, resp} {
			t.Run(fmt.Sprint(mode, path), func(t *testing.T) {
				f := setup(t)
				for _, e := range []vault.Entry{
					{Type: token.PHONE, Value: "378-282-246310005"},
					{Type: token.PHONE, Value: number},
					{Type: token.PW, Value: "fakeBreeze"},
				} {
					_, err := f.v.GetOrCreate(t.Context(), e)
					require.NoError(t, err)
				}
				for _, c := range cases {
					for _, body := range caseBodies(t, path, c.text, c.in) {
						f.refusedOrMasked(exchange{mode: mode, path: path, body: body}, c.refuse)
					}
				}
			})
		}
	}
}

// Review 23: with PW 42 and PW "[42] kg" saved, a quoted line that only
// starts like a document is prose, as on f7a8f05: it forwards with the
// longer value masked, lone surrogate or not.
func TestDocumentPrefixIsProse(t *testing.T) {
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		for _, path := range []string{anth, chat, resp} {
			t.Run(fmt.Sprint(mode, path), func(t *testing.T) {
				f := setup(t)
				for _, value := range []string{"42", "[42] kg"} {
					_, err := f.v.GetOrCreate(t.Context(), vault.Entry{Type: token.PW, Value: value})
					require.NoError(t, err)
				}
				for _, text := range []string{
					`"[42] kg \ud800"`,
					`"[42] kg \ud800"` + "\nann@example.invalid",
					`"[42] \ud800"` + "\nann@example.invalid",
				} {
					sent, _ := f.post(exchange{mode: mode, path: path, body: userMessages(t, text), reply: `{}`})
					require.NotContains(t, sent, "[42] kg", text)
					require.NotContains(t, sent, "example.invalid", text)
				}
			})
		}
	}
}

// Where a mixed-record case is sent: as a tool result, as user messages.
const (
	inResults = 1 << iota
	inUsers
)

func caseBodies(t *testing.T, path, text string, in int) []string {
	t.Helper()
	var bodies []string
	if in&inResults != 0 {
		bodies = append(bodies, toolResult(t, path, text))
	}
	if in&inUsers != 0 {
		bodies = append(bodies, userMessages(t, text))
	}
	return bodies
}

// refusedOrMasked checks that x is refused with the vault unchanged, or
// forwarded with every e-mail and saved value masked.
func (f *fixture) refusedOrMasked(x exchange, refuse bool) {
	t := f.t
	t.Helper()
	if !refuse {
		x.reply = `{}`
		sent, _ := f.post(x)
		for _, plain := range []string{"example.invalid", "fakeBreeze", "378282246310005"} {
			require.NotContains(t, sent, plain, x.body)
		}
		return
	}
	before := vaultState(t, f.cfg.Paths.VaultDB)
	f.refused(x)
	require.Equal(t, before, vaultState(t, f.cfg.Paths.VaultDB), x.body)
}

// toolResult is a request whose only model-bound text is one tool result.
func toolResult(t *testing.T, path, output string) string {
	t.Helper()
	var body map[string]any
	switch path {
	case anth:
		body = map[string]any{"messages": []any{
			map[string]any{"role": "assistant", "content": []any{
				map[string]any{"type": "tool_use", "id": "c", "name": "run", "input": map[string]any{}},
			}},
			map[string]any{"role": "user", "content": []any{
				map[string]any{"type": "tool_result", "tool_use_id": "c", "content": output},
			}},
		}}
	case chat:
		body = map[string]any{"messages": []any{map[string]any{"role": "tool", "tool_call_id": "c", "content": output}}}
	default:
		body = map[string]any{"input": []any{map[string]any{"type": "function_call_output", "call_id": "c", "output": output}}}
	}
	body["model"] = "fake"
	data, err := json.Marshal(body)
	require.NoError(t, err)
	return string(data)
}

// Review 54-1 R1-3: a saved number in a member a repeated name shadows, in
// a record the strict decoder rejects (an unpaired surrogate escape), still
// refuses the record its bare handle would break, with nothing written.
func TestShadowedSavedNumberRefusesRecord(t *testing.T) {
	spellingCase(t, token.PHONE, []string{"0.1234-5678", "0.12345678"}, func(_ *testing.T, f *fixture, x exchange, _ string) {
		f.refuses(x, `{"n":"[0.12345678]","n":2,"x":"\ud800"}`+"\n[2]")
	})
}
