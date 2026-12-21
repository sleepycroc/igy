//go:build darwin || linux

package wrap

import (
	"bytes"
	"errors"
	"os"
	"sync/atomic"
)

const (
	csi       = "\x1b["
	utf8CSI   = "\u009b"
	fullReset = "\x1bc"
)

var errModeLimit = errors.New("igy run: terminal mode sequence exceeds limit")

// Only the output reader parses requests. The input reader snapshots the
// requested framing at the opener, so a later toggle cannot unbalance it.
type pasteFilter struct {
	requested    *atomic.Bool
	pending      []byte
	ownsTerminal bool
}

func (f *pasteFilter) filter(data []byte) ([]byte, error) {
	if len(f.pending) == 0 && bytes.IndexByte(data, csi[0]) < 0 && bytes.IndexByte(data, utf8CSI[0]) < 0 {
		return data, nil
	}
	out := make([]byte, 0, len(f.pending)+len(data))
	for _, b := range data {
		switch {
		case b == csi[0] || b == utf8CSI[0]:
			out = append(out, f.pending...)
			f.pending = append(f.pending[:0], b)
		case len(f.pending) == 0:
			out = append(out, b)
		case b == 0x18 || b == 0x1a: // CAN and SUB cancel a pending sequence.
			out = append(out, f.pending...)
			out = append(out, b)
			f.pending = f.pending[:0]
		case b < ' ' || b == 127:
			// C0 controls such as CR execute in place without terminating
			// ESC/CSI parsing. Preserve them even if mode 2004 is removed.
			out = append(out, b)
		case len(f.pending) >= 4096:
			// Do not pass through a mode change we cannot safely parse.
			return nil, errModeLimit
		default:
			f.pending = append(f.pending, b)
			if f.incomplete(b) {
				continue
			}
			out = f.complete(out, b)
			f.pending = f.pending[:0]
		}
	}
	return out, nil
}

func (f *pasteFilter) incomplete(b byte) bool {
	if len(f.pending) == 2 {
		return string(f.pending) == csi || string(f.pending) == utf8CSI
	}
	// Parameter bytes (including ':' subparameters) and intermediates
	// such as '!' precede the CSI final byte.
	return b >= 0x20 && b <= 0x3f
}

func (f *pasteFilter) complete(out []byte, final byte) []byte {
	switch {
	case string(f.pending) == fullReset || bytes.HasSuffix(f.pending, []byte("!p")):
		f.requested.Store(false)
		out = append(out, f.pending...)
		// Keep reset and re-enable in one queue entry, before any prompt.
		// A pipe-only run never took ownership of an outer terminal.
		if f.ownsTerminal {
			out = append(out, enablePaste...)
		}
		return out
	case (final == 'h' || final == 'l') && len(f.pending) > 3 && f.pending[2] == '?':
		return f.rewriteModes(out, final)
	default:
		return append(out, f.pending...)
	}
}

func (f *pasteFilter) rewriteModes(out []byte, final byte) []byte {
	first := true
	// Both ESC [ and the UTF-8 encoding of U+009B occupy two bytes.
	params := f.pending[3 : len(f.pending)-1]
	for param := range bytes.SplitSeq(params, []byte{';'}) {
		mode, _, _ := bytes.Cut(param, []byte{':'})
		if string(bytes.TrimLeft(mode, "0")) == "2004" {
			f.requested.Store(final == 'h')
			continue
		}
		if first {
			out = append(out, f.pending[:3]...)
			first = false
		} else {
			out = append(out, ';')
		}
		out = append(out, param...)
	}
	if !first {
		out = append(out, final)
	}
	return out
}

func (r relay) readOutput(wake *os.File, emit func([]byte) error) error {
	filter := pasteFilter{requested: &r.stream.requested, ownsTerminal: r.input >= 0}
	discard := false
	err := r.pump(wake, true, func(data []byte) error {
		if discard {
			return nil
		}
		visible, filterErr := filter.filter(data)
		if filterErr != nil {
			// Stop the session without displaying unparsed controls. Darwin
			// may still need the master drained before the child can exit.
			discard = true
			r.stop(filterErr)
			return nil
		}
		if len(visible) != 0 {
			return emit(visible)
		}
		return nil
	})
	if err == nil && !discard && len(filter.pending) != 0 {
		return emit(filter.pending)
	}
	return err
}
