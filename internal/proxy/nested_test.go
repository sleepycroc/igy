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
				sent, _ := f.post(exchange{path: path, body: fmt.Sprintf(body, doc), mode: mode, reply: `{}`})
				var wire struct {
					Messages []struct{ Content json.RawMessage }
					Input    []struct{ Output string }
				}
				require.NoError(t, json.Unmarshal([]byte(sent), &wire))
				var text string
				switch path {
				case anth:
					var blocks []struct{ Content string }
					require.NoError(t, json.Unmarshal(wire.Messages[0].Content, &blocks))
					text = blocks[0].Content
				case chat:
					require.NoError(t, json.Unmarshal(wire.Messages[1].Content, &text))
				case resp:
					text = wire.Input[0].Output
				}
				first, _, _ := strings.Cut(text, "\n")
				require.JSONEq(t, fmt.Sprintf(`{"stdout":%q,"map":{%q:"ok"}}`, h, h), first)
			})
		}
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
