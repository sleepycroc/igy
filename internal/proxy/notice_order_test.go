package proxy_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/proxy"
)

const answerItem = `{"type":"message","id":"model","role":"assistant","content":[{"type":"output_text","text":"DONE"}]}`

func TestResponsesCallKeepsOneIndexAfterNotices(t *testing.T) {
	f := setup(t)
	x := calls("exec_command", f.pw, f.mail)[5]
	x.body = `{"input":"` + fake + `"}`
	_, got := f.post(x)
	items := snapshotItems(t, got)
	require.Len(t, items, 3)
	require.Contains(t, string(items[0]), "[igy] masked:")
	require.Contains(t, string(items[1]), "[igy] restored:")
	require.Contains(t, string(items[2]), `"id":"fc_1"`)
	var indexes []int
	for line := range strings.SplitSeq(got, "\n") {
		if data, ok := strings.CutPrefix(line, "data: "); ok {
			var event struct {
				ItemID string `json:"item_id"`
				Item   struct{ ID string }
				Index  int `json:"output_index"`
			}
			require.NoError(t, json.Unmarshal([]byte(data), &event))
			if event.ItemID == "fc_1" || event.Item.ID == "fc_1" {
				indexes = append(indexes, event.Index)
			}
		}
	}
	require.Equal(t, []int{2, 2, 2, 2}, indexes)
}

func TestModelAnswerRemainsLast(t *testing.T) {
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		for _, x := range []exchange{
			{path: anth, reply: `{"content":[{"type":"text","text":"DONE"}]}`},
			{path: chat, reply: `{"choices":[{"index":3,"message":{"role":"assistant","content":"DONE"},"finish_reason":"stop"}]}`},
			{path: resp, reply: `{"output":[` + answerItem + `]}`},
			{path: anth, reply: events(
				`{"type":"message_start","message":{"content":[]}}`,
				`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
				`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"DONE"}}`,
				`{"type":"content_block_stop","index":0}`,
				`{"type":"message_delta","delta":{"stop_reason":"end_turn"}}`,
				`{"type":"message_stop"}`)},
			{path: chat, reply: events(
				`{"choices":[{"index":3,"delta":{"role":"assistant","content":"DONE"}}]}`,
				`{"choices":[{"index":3,"delta":{},"finish_reason":"stop"}]}`, `[DONE]`)},
			{path: resp, reply: events(
				`{"type":"response.created","sequence_number":0,"response":{"output":[]}}`,
				`{"type":"response.output_item.added","sequence_number":1,"output_index":0,"item":{"type":"message","id":"model","content":[]}}`,
				`{"type":"response.output_text.delta","sequence_number":2,"item_id":"model","output_index":0,"content_index":0,"delta":"DONE"}`,
				`{"type":"response.output_item.done","sequence_number":3,"output_index":0,"item":`+answerItem+`}`,
				`{"type":"response.completed","sequence_number":4,"response":{"output":[`+answerItem+`]}}`)},
		} {
			streaming := strings.HasPrefix(x.reply, "data:")
			kind := "json"
			if streaming {
				kind = "sse"
			}
			t.Run(string(mode)+x.path+"/"+kind, func(t *testing.T) {
				f := setup(t)
				x.mode = mode
				x.body = `{"messages":[{"role":"user","content":"` + fake + `"}]}`
				if x.path == resp {
					x.body = `{"input":"` + fake + `"}`
				}
				_, got := f.post(x)
				var texts []string
				if streaming {
					texts = streamTexts(t, x.path, got)
				} else {
					texts = answerTexts(t, x.path, got)
				}
				require.Len(t, texts, 2)
				require.Contains(t, texts[0], "[igy] masked:")
				require.Contains(t, texts[0], f.pw)
				require.Equal(t, "DONE", texts[1])
			})
		}
	}
}

type outputMessage struct {
	ID      string
	Content []struct{ Text string }
}

func answerTexts(t *testing.T, path, reply string) []string {
	t.Helper()
	var body struct {
		outputMessage
		Output  []outputMessage
		Choices []struct {
			Message struct{ Content string }
			Index   int
		}
	}
	require.NoError(t, json.Unmarshal([]byte(reply), &body))
	switch path {
	case anth:
		require.Len(t, body.Content, 2)
		return []string{body.Content[0].Text, body.Content[1].Text}
	case chat:
		require.Len(t, body.Choices, 1)
		require.Equal(t, 3, body.Choices[0].Index)
		content := body.Choices[0].Message.Content
		sep := strings.LastIndexByte(content, '\n')
		require.NotEqual(t, -1, sep)
		return []string{content[:sep], content[sep+1:]}
	default:
		require.Len(t, body.Output, 2)
		require.Equal(t, "model", body.Output[1].ID)
		return []string{body.Output[0].Content[0].Text, body.Output[1].Content[0].Text}
	}
}

func streamTexts(t *testing.T, path, reply string) []string {
	t.Helper()
	var texts []string
	var blocks []int
	n := 0
	for line := range strings.SplitSeq(reply, "\n") {
		data, ok := strings.CutPrefix(line, "data: ")
		if !ok || data == "[DONE]" {
			continue
		}
		var frame struct {
			Type     string
			Delta    json.RawMessage
			Response json.RawMessage
			Choices  []struct {
				Delta struct{ Content string }
				Index int
			}
			Index    int
			Output   int `json:"output_index"`
			Sequence int `json:"sequence_number"`
		}
		require.NoError(t, json.Unmarshal([]byte(data), &frame))
		switch path {
		case anth:
			if strings.HasPrefix(frame.Type, "content_block_") {
				blocks = append(blocks, frame.Index)
			}
			if frame.Type == "content_block_delta" {
				var delta struct{ Text string }
				require.NoError(t, json.Unmarshal(frame.Delta, &delta))
				texts = append(texts, delta.Text)
			}
		case chat:
			for _, choice := range frame.Choices {
				require.Equal(t, 3, choice.Index)
				if choice.Delta.Content != "" {
					texts = append(texts, choice.Delta.Content)
				}
			}
		case resp:
			require.Equal(t, n, frame.Sequence)
			n++
			switch frame.Type {
			case "response.output_item.added", "response.output_item.done":
				blocks = append(blocks, frame.Output)
			case "response.output_text.delta":
				var text string
				require.NoError(t, json.Unmarshal(frame.Delta, &text))
				require.Equal(t, len(texts), frame.Output)
				texts = append(texts, text)
			case "response.completed":
				require.Equal(t, texts, answerTexts(t, resp, string(frame.Response)))
			}
		}
	}
	want := map[string][]int{anth: {0, 0, 0, 1, 1, 1}, resp: {0, 0, 1, 1}}
	require.Equal(t, want[path], blocks)
	return texts
}
