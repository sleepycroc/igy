package wrap

import (
	"context"
	"errors"
	"fmt"
	"io"
)

type pastePhase uint8

const (
	typing pastePhase = iota
	collecting
	rejected
	cancelled
)

var errPasteCancelled = errors.New("igy run: interrupted paste discarded")

// Keep a possible closing delimiter separate from the bounded payload. In
// discard mode only this prefix survives, even across arbitrarily many reads.
func (s *inputStream) pasted(ctx context.Context, b byte) error {
	if s.phase == cancelled && (b == '\r' || b == '\n') {
		s.endPrefix = 0
		_, err := s.dest.Write([]byte{b})
		return err
	}
	if b == 3 || b == 4 || b == 0x1d {
		return s.interrupt(b)
	}
	if b == pasteEnd[s.endPrefix] {
		s.endPrefix++
		if s.endPrefix == len(pasteEnd) {
			s.endPrefix = 0
			return s.closePaste(ctx)
		}
		return nil
	}
	for i := range s.endPrefix {
		if err := s.payload(pasteEnd[i]); err != nil {
			return err
		}
	}
	s.endPrefix = 0
	if b == pasteEnd[0] {
		s.endPrefix = 1
		return nil
	}
	return s.payload(b)
}

func (r *Runner) pasteLimit() int {
	if r.MaxPasteBytes > 0 {
		return r.MaxPasteBytes
	}
	return maxInput
}

func (s *inputStream) payload(b byte) error {
	if s.phase != collecting {
		return nil
	}
	if len(s.paste) < s.runner.pasteLimit() {
		s.paste = append(s.paste, b)
		return nil
	}
	s.phase = rejected
	return s.discard("oversized paste discarded; waiting for paste end (Ctrl-C to interrupt)")
}

func (s *inputStream) discard(reason string) error {
	clear(s.paste)
	s.paste = nil
	_, err := fmt.Fprintln(s.runner.Notices, "[igy]", reason)
	return err
}

func (s *inputStream) closePaste(ctx context.Context) error {
	phase := s.phase
	s.phase = typing
	switch phase {
	case collecting:
		text, err := s.runner.mask(ctx, string(s.paste))
		clear(s.paste)
		s.paste = nil
		if err != nil {
			return err
		}
		_, err = io.WriteString(s.dest, text+s.closer)
		return err
	case rejected:
		// Balance the forwarded opener and resume typing in this same read.
		_, err := io.WriteString(s.dest, s.closer)
		return err
	case cancelled, typing:
		return nil
	}
	return nil
}

// A cancel balances the opener before forwarding the control byte. Keep
// discarding printable bytes until the real closing delimiter: a control
// byte embedded in a paste is not proof the following bytes were typed.
func (s *inputStream) interrupt(b byte) error {
	s.endPrefix = 0
	if s.phase == cancelled {
		if b == 3 {
			s.aborted = true
			return errPasteCancelled
		}
		_, err := s.dest.Write([]byte{b})
		return err
	}
	s.phase = cancelled
	if err := s.discard("interrupted paste discarded; Ctrl-C again to exit"); err != nil {
		return err
	}
	_, err := io.WriteString(s.dest, s.closer+string([]byte{b}))
	return err
}

func (s *inputStream) finish() error {
	s.clearText()
	clear(s.line[:cap(s.line)])
	if s.phase == collecting {
		return s.discard("incomplete paste discarded; waiting for paste end (Ctrl-C twice to exit)")
	}
	// Mask or a notice writer may have panicked during closePaste.
	clear(s.paste)
	s.paste = nil
	return nil
}

// After a relay failure or child exit only framing matters. Never buffer,
// mask, or forward the discarded bytes. Keep partial markers across reads.
func (s *inputStream) discardBytes(data []byte) {
	for _, b := range data {
		if s.phase == typing {
			s.opening(b)
			continue
		}
		if b == 3 {
			if s.phase == cancelled {
				s.aborted = true
			}
			s.phase = cancelled
		}
		if b != pasteEnd[s.endPrefix] {
			s.endPrefix = 0
		}
		if b == pasteEnd[s.endPrefix] {
			s.endPrefix++
			if s.endPrefix == len(pasteEnd) {
				s.phase, s.endPrefix, s.aborted = typing, 0, false
			}
		}
	}
}
