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
						sent, _ := f.post(exchange{path: path, body: fmt.Sprintf(body, tc.prefix+tc.record+tc.suffix), mode: mode, reply: `{}`})
						text, _, _ := strings.Cut(resultText(t, path, sent), "\n[igy]")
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
