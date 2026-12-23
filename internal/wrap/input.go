// Package wrap runs a harness behind igy's user-input masking boundary.
package wrap

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync/atomic"

	"github.com/sleepycroc/igy/internal/engine"
)

const (
	pasteStart = "\x1b[200~"
	pasteEnd   = "\x1b[201~"
	maxInput   = 16 << 20
)

var errInputLimit = errors.New("igy run: input exceeds masking limit")

// AfterExit is called after Wait, including for unsuccessful harnesses.
type AfterExit interface {
	AfterExit(context.Context, int) error
}

// Runner borrows an opened engine and the caller's terminal streams.
type Runner struct {
	Input   io.Reader
	Output  io.Writer
	Notices io.Writer
	Hook    AfterExit
	Engine  *engine.Engine
	Session engine.Session
	// MaxPasteBytes bounds a single paste payload. Zero uses 16 MiB.
	MaxPasteBytes int
}

func (r *Runner) mask(ctx context.Context, text string) (string, error) {
	results, err := r.maskInputs(ctx, []string{text})
	if err != nil {
		return "", err
	}
	return results[0], nil
}

// An operand can be a prompt even without a subcommand or print flag.
// Scan argv rather than guessing harness grammar; Mask leaves unmatched
// bytes alone, including option names and separators in --option=value.
func (r *Runner) maskInputs(ctx context.Context, texts []string) ([]string, error) {
	results, err := r.Engine.MaskBatch(ctx, r.Session, engine.UserInput, texts)
	if err != nil {
		return nil, err
	}
	safe := make([]string, len(results))
	for i, result := range results {
		for _, line := range result.Notices {
			if _, err = fmt.Fprintln(r.Notices, line); err != nil {
				return nil, err
			}
		}
		safe[i] = result.Text
	}
	return safe, nil
}

type inputStream struct {
	runner      *Runner
	dest        io.Writer
	closer      string
	paste       []byte
	line        []byte
	burst       []byte
	prefix      int
	sent        int
	released    int
	endPrefix   int
	requested   atomic.Bool
	stringBytes uint16
	phase       pastePhase
	sequence    inputSequence
	overflow    bool
}

func (s *inputStream) write(ctx context.Context, data []byte) error {
	for _, b := range data {
		// After shortcut release only a complete delayed paste opener can
		// continue the match. On mismatch replay any speculative bytes
		// (e.g. the 2 in "2 ") as text, never as a report introducer.
		if s.sent != 0 && b != pasteStart[s.prefix] {
			s.released = s.sent
			for i := s.sent; i < s.prefix; i++ {
				s.bufferText(pasteStart[i])
			}
			s.prefix, s.sent = 0, 0
		}
		var err error
		switch {
		case s.phase != typing:
			err = s.pasted(ctx, b)
		case s.prefix != 0 || s.sequence != ordinary:
			err = s.escapeByte(b)
		case b >= ' ' && b != 127:
			s.bufferText(b)
		default:
			err = s.control(ctx, b)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *inputStream) control(ctx context.Context, b byte) error {
	if err := s.flushText(ctx); err != nil {
		return err
	}
	if b == pasteStart[0] {
		s.prefix = 1
		return nil
	}
	if _, err := s.dest.Write([]byte{b}); err != nil {
		return err
	}
	return s.typed(ctx, b)
}

func (s *inputStream) typed(ctx context.Context, b byte) error {
	switch b {
	case '\n', '\r':
		if len(s.line) == 0 {
			return nil
		}
		text := string(s.line)
		clear(s.line)
		s.line = s.line[:0]
		result, err := s.runner.Engine.Mask(ctx, s.runner.Session, engine.UserInput, text)
		if err == nil && result.Text != text {
			const notice = "[igy] sensitive typed input already reached the harness; paste to mask before delivery"
			_, err = fmt.Fprintln(s.runner.Notices, notice)
		}
		return err
	case 3, 21:
		s.line = s.line[:0]
	case 8, 127:
		s.line = s.line[:max(0, len(s.line)-1)]
	default:
		if b >= ' ' && len(s.line) < maxInput {
			s.line = append(s.line, b)
		}
	}
	return nil
}
