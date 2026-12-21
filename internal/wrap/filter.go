//go:build darwin || linux

package wrap

import (
	"bytes"
	"os"
	"sync/atomic"
)

// Only the output reader parses requests. The input reader snapshots the
// requested framing at the opener, so a later toggle cannot unbalance it.
type pasteFilter struct {
	requested *atomic.Bool
	pending   []byte
}

func (f *pasteFilter) filter(data []byte) []byte {
	if len(f.pending) == 0 && !bytes.Contains(data, []byte{'\x1b'}) {
		return data
	}
	const prefix = "\x1b[?2004"
	out := make([]byte, 0, len(f.pending)+len(data))
	for _, b := range data {
		n := len(f.pending)
		switch {
		case n < len(prefix) && b == prefix[n]:
			f.pending = append(f.pending, b)
		case n == len(prefix) && (b == 'h' || b == 'l'):
			f.requested.Store(b == 'h')
			f.pending = f.pending[:0]
		default:
			out = append(out, f.pending...)
			f.pending = f.pending[:0]
			if b == '\x1b' {
				f.pending = append(f.pending, b)
			} else {
				out = append(out, b)
			}
		}
	}
	return out
}

func (r relay) readOutput(wake *os.File, emit func([]byte) error) error {
	filter := pasteFilter{requested: &r.stream.requested}
	err := r.pump(wake, true, func(data []byte) error {
		if visible := filter.filter(data); len(visible) != 0 {
			return emit(visible)
		}
		return nil
	})
	if err == nil && len(filter.pending) != 0 {
		return emit(filter.pending)
	}
	return err
}
