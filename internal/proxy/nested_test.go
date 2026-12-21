package proxy_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/proxy"
)

func TestToolResultJSONStringsAreMasked(t *testing.T) {
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		for path, body := range map[string]string{
			anth: `{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"c","content":%q}]}]}`,
			chat: `{"messages":[{"role":"tool","tool_call_id":"c","content":%q}]}`,
			resp: `{"input":[{"type":"function_call_output","call_id":"c","output":%q}]}`,
		} {
			t.Run(string(mode)+path, func(t *testing.T) {
				f := setup(t)
				h := quotedPassword(t, f)
				capture := func(t *testing.T, value string) string {
					t.Helper()
					sent, _ := f.post(exchange{path: path, body: fmt.Sprintf(body, value), mode: mode, reply: `{}`})
					text, _, _ := strings.Cut(resultText(t, path, sent), "\n[igy]")
					return text
				}
				for name, tail := range map[string]string{
					"truncated":      "\n{\"exit\":0}",
					"trailing-comma": ",}",
					"duplicate":      `,"stdout":"ok"}`,
				} {
					t.Run(name, func(t *testing.T) {
						// Compare both members before a map decoder can discard the first.
						const prefix = `INFO {"stdout":`
						got := capture(t, prefix+fmt.Sprintf("%q", quoted)+tail)
						require.Equal(t, prefix+fmt.Sprintf("%q", h)+tail, got)
					})
				}
				for name, closing := range map[string]string{"wrapped": "}", "truncated-wrapper": ""} {
					t.Run(name, func(t *testing.T) {
						log := fmt.Sprintf(`INFO {"stdout":%q,%q:1}`, quoted, quoted)
						got := capture(t, fmt.Sprintf(`{"stdout":%q`, log)+closing)
						require.Equal(t, closing == "}", strings.HasSuffix(got, "}"))
						var wrapper struct{ Stdout string }
						require.NoError(t, json.Unmarshal([]byte(strings.TrimSuffix(got, "}")+"}"), &wrapper))
						require.True(t, strings.HasPrefix(wrapper.Stdout, "INFO "))
						require.JSONEq(t, fmt.Sprintf(`{"stdout":%q,%q:1}`, h, h), strings.TrimPrefix(wrapper.Stdout, "INFO "))
					})
				}
				doc := fmt.Sprintf(`{"stdout":%q,"map":{%q:"ok"}}`, quoted, quoted)
				pretty := fmt.Sprintf("{\n  \"stdout\" : %q,\n  \"map\" : {\n    %q : \"ok\"\n  }\n}", quoted, quoted)
				for _, tc := range []struct{ name, prefix, record, suffix string }{
					{"single", "", doc, ""},
					{"pretty", " \n\t", pretty, "  \r\n"},
					{"records", "", doc, "\n{\"exit\":0}"},
					{"logs", "start\r\n  ", doc, "\t\r\nend"},
					{"mixed", "log\n", pretty, "\n{\"exit\":0}\nend"},
					{"second", "{\"exit\":0}\r\n\t", pretty, "  \nend"},
					{"prefix", "INFO ", doc, "\n{\"exit\":0}"},
					{"suffix", "", doc, " [ok]"},
					{"adjacent", "{\"exit\":0} ", doc, ""},
					{"array", "[INFO] [", doc, "] [ok]"},
				} {
					t.Run(tc.name, func(t *testing.T) {
						text := capture(t, tc.prefix+tc.record+tc.suffix)
						require.True(t, strings.HasPrefix(text, tc.prefix), text)
						require.True(t, strings.HasSuffix(text, tc.suffix), text)
						require.JSONEq(t, fmt.Sprintf(`{"stdout":%q,"map":{%q:"ok"}}`, h, h), strings.TrimSuffix(strings.TrimPrefix(text, tc.prefix), tc.suffix))
					})
				}
			})
		}
	}
}

func resultText(t *testing.T, path, sent string) string {
	t.Helper()
	var wire struct {
		Messages []struct{ Content json.RawMessage }
		Input    []struct{ Output string }
	}
	require.NoError(t, json.Unmarshal([]byte(sent), &wire))
	switch path {
	case anth:
		var blocks []struct{ Content string }
		require.NoError(t, json.Unmarshal(wire.Messages[0].Content, &blocks))
		return blocks[0].Content
	case chat:
		var text string
		require.NoError(t, json.Unmarshal(wire.Messages[1].Content, &text))
		return text
	default:
		return wire.Input[0].Output
	}
}

func TestRecursiveModelBoundStrings(t *testing.T) {
	for _, path := range []string{"/unknown", anth, chat, resp} {
		t.Run(path, func(t *testing.T) {
			f := setup(t)
			h := quotedPassword(t, f)
			inner := fmt.Sprintf(`[{%q:%q},9007199254740993]`, quoted, quoted)
			outer := fmt.Sprintf(`{"raw":%q,"items":%q}`, fake, inner)
			sent, _ := f.post(exchange{path: path, body: fmt.Sprintf(`{"extra":%q}`, outer), reply: `{}`})
			var wire struct{ Extra string }
			var decoded struct{ Raw, Items string }
			require.NoError(t, json.Unmarshal([]byte(sent), &wire))
			require.NoError(t, json.Unmarshal([]byte(wire.Extra), &decoded))
			require.Equal(t, f.pw, decoded.Raw)
			require.JSONEq(t, fmt.Sprintf(`[{%q:%q},9007199254740993]`, h, h), decoded.Items)
			require.Contains(t, decoded.Items, "9007199254740993")
		})
	}
}
