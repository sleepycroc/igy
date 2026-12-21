package proxy_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sleepycroc/igy/internal/proxy"
)

func parallelCalls(handles []string, order []int) string {
	frames := make([]string, 0, len(handles)+3*len(order)+1)
	items := make([]string, 0, len(handles))
	for i, h := range handles {
		item := fmt.Sprintf(`{"id":"fc_%d","call_id":"c%d","type":"function_call","name":"exec_command","arguments":%q}`, i, i, fmt.Sprintf(`{"cmd":"echo %s"}`, h))
		items = append(items, item)
		frames = append(frames, fmt.Sprintf(`{"type":"response.output_item.added","sequence_number":%d,"output_index":%d,"item":{"id":"fc_%d","type":"function_call","name":"exec_command","arguments":""}}`, i, i, i))
	}
	for _, i := range order {
		args := fmt.Sprintf(`{"cmd":"echo %s"}`, handles[i])
		frames = append(frames, fmt.Sprintf(`{"type":"response.function_call_arguments.delta","sequence_number":%d,"output_index":%d,"item_id":"fc_%d","delta":%q}`, len(frames), i, i, args))
		frames = append(frames, fmt.Sprintf(`{"type":"response.function_call_arguments.done","sequence_number":%d,"output_index":%d,"item_id":"fc_%d","arguments":%q}`, len(frames), i, i, args))
		frames = append(frames, fmt.Sprintf(`{"type":"response.output_item.done","sequence_number":%d,"output_index":%d,"item":%s}`, len(frames), i, items[i]))
	}
	frames = append(frames, fmt.Sprintf(`{"type":"response.completed","sequence_number":%d,"response":{"status":"completed","output":[%s]}}`, len(frames), strings.Join(items, ",")))
	return events(frames...)
}

type responseFrame struct {
	Index    *int `json:"output_index"`
	Type     string
	ItemID   string `json:"item_id"`
	Item     struct{ ID string }
	Sequence int `json:"sequence_number"`
}

func responseFrames(t *testing.T, got string) []responseFrame {
	t.Helper()
	var frames []responseFrame
	for line := range strings.SplitSeq(got, "\n") {
		if raw, ok := strings.CutPrefix(line, "data: "); ok {
			var frame responseFrame
			require.NoError(t, json.Unmarshal([]byte(raw), &frame))
			require.Equal(t, len(frames), frame.Sequence)
			frames = append(frames, frame)
		}
	}
	return frames
}

func TestParallelCallEventIndexesMatchSnapshot(t *testing.T) {
	for _, mode := range []proxy.Mode{proxy.Restore, proxy.MaskOnly} {
		orders := [][]int{{0, 1}, {1, 0}}
		if mode == proxy.Restore {
			// Call zero completes only in the terminal snapshot.
			orders = append(orders, []int{1})
		}
		for _, order := range orders {
			t.Run(fmt.Sprintf("%s/%v", mode, order), func(t *testing.T) {
				f := setup(t)
				reply := parallelCalls([]string{f.pw, f.mail}, order)
				_, got := f.post(exchange{path: resp, mode: mode, body: `{"stream":true,"parallel_tool_calls":true,"input":"` + fake + `"}`, reply: reply})
				items := snapshotItems(t, got)
				ids := make([]string, len(items))
				for i, item := range items {
					var part outputMessage
					require.NoError(t, json.Unmarshal(item, &part))
					require.NotEmpty(t, part.ID)
					require.NotContains(t, ids, part.ID)
					ids[i] = part.ID
				}
				if mode == proxy.Restore {
					require.Len(t, ids, 5)
					require.Contains(t, string(items[1]), "[igy] restored: "+f.pw)
					require.Contains(t, string(items[3]), "[igy] restored: "+f.mail)
					require.Equal(t, "fc_0", ids[2])
					require.Equal(t, "fc_1", ids[4])
				} else {
					require.Len(t, ids, 3)
				}
				requireFrameIndexes(t, responseFrames(t, got), ids)
			})
		}
	}
}

func requireFrameIndexes(t *testing.T, frames []responseFrame, ids []string) {
	t.Helper()
	var added []string
	for _, frame := range frames {
		if frame.Type == "response.completed" {
			continue
		}
		id := frame.ItemID
		if frame.Item.ID != "" {
			id = frame.Item.ID
		}
		require.NotNil(t, frame.Index)
		require.GreaterOrEqual(t, *frame.Index, 0)
		require.Less(t, *frame.Index, len(ids))
		require.Equal(t, ids[*frame.Index], id, frame.Type)
		if frame.Type == "response.output_item.added" {
			added = append(added, id)
		}
	}
	require.Equal(t, ids, added)
}
