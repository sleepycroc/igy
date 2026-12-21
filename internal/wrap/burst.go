package wrap

import (
	"context"
	"fmt"
	"io"
	"strings"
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
	s.released = 0
	s.overflow = false
}

func (s *inputStream) flushText(ctx context.Context) error {
	defer s.clearText()
	if s.overflow {
		_, err := fmt.Fprintln(s.runner.Notices, "[igy] oversized input burst discarded")
		return err
	}
	if len(s.burst) == 0 {
		return nil
	}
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
	safe, err := s.maskBurst(ctx, string(s.burst))
	if err != nil {
		return err
	}
	_, err = io.WriteString(s.dest, safe)
	return err
}

func (s *inputStream) maskBurst(ctx context.Context, text string) (string, error) {
	safe, err := s.runner.mask(ctx, text)
	if err != nil {
		return "", err
	}
	// A late report final can hide the word boundary of an adjacent key.
	// Check the entire burst first so a shortcut can never exempt text.
	// Only split the framing if a substitution begins at that boundary.
	if n := reportBoundary(s.released, text); n > 0 && strings.HasPrefix(safe, text[:n]) {
		tail, maskErr := s.runner.mask(ctx, safe[n:])
		if maskErr != nil {
			return "", maskErr
		}
		if tail != safe[n:] || !strings.HasPrefix(safe, text[:n+1]) {
			return text[:n] + s.frame(tail), nil
		}
	}
	if safe == text {
		return text, nil
	}
	return s.frame(safe), nil
}

func (s *inputStream) frame(text string) string {
	if s.requested.Load() {
		return pasteStart + text + pasteEnd
	}
	return text
}
