package wrap

import (
	"context"
	"fmt"
	"io"
	"unicode/utf8"
)

// Unmarked text has no trustworthy boundary at a read(2) split. Hold the
// whole candidate, including a short first fragment, until a control key
// or an idle gap. Never release a chunk just because the buffer filled.
const (
	burstBytes      = 8
	burstIdleMillis = 5
)

func (s *inputStream) bufferText(b byte) {
	if s.overflow {
		return
	}
	if len(s.burst) == max(burstBytes-1, s.runner.pasteLimit()) {
		s.clearText()
		s.overflow = true
		return
	}
	s.burst = append(s.burst, b)
}

func (s *inputStream) clearText() {
	clear(s.burst)
	s.burst = nil
	s.overflow = false
}

func (s *inputStream) flushText(ctx context.Context) error {
	if s.overflow {
		s.clearText()
		_, err := fmt.Fprintln(s.runner.Notices, "[igy] oversized input burst discarded")
		return err
	}
	if len(s.burst) == 0 {
		return nil
	}
	defer s.clearText()
	if len(s.burst) < burstBytes {
		if _, err := s.dest.Write(s.burst); err != nil {
			return err
		}
		for _, b := range s.burst {
			if err := s.typed(ctx, b); err != nil {
				return err
			}
		}
		return nil
	}
	text := string(s.burst)
	safe, err := s.runner.mask(ctx, text)
	if err != nil {
		return err
	}
	// A short IME commit can exceed the byte threshold. Scan it, but
	// preserve its ordinary key semantics if no substitution was needed.
	if s.requested.Load() && (safe != text || utf8.RuneCountInString(text) >= burstBytes) {
		safe = pasteStart + safe + pasteEnd
	}
	_, err = io.WriteString(s.dest, safe)
	return err
}
