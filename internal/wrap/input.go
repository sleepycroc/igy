// Package wrap runs a harness behind igy's user-input masking boundary.
package wrap

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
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
	result, err := r.Engine.Mask(ctx, r.Session, engine.UserInput, text)
	if err != nil {
		return "", err
	}
	for _, line := range result.Notices {
		if _, err = fmt.Fprintln(r.Notices, line); err != nil {
			return "", err
		}
	}
	return result.Text, nil
}

// An operand can be a prompt even without a subcommand or print flag.
// Scan argv rather than guessing harness grammar; Mask leaves unmatched
// bytes alone, including option names and separators in --option=value.
func (r *Runner) args(ctx context.Context, args []string) ([]string, error) {
	args = slices.Clone(args)
	for i, arg := range args {
		safe, err := r.mask(ctx, arg)
		if err != nil {
			return nil, err
		}
		args[i] = safe
	}
	return args, nil
}

type inputStream struct {
	runner    *Runner
	dest      io.Writer
	closer    string
	paste     []byte
	line      []byte
	burst     []byte
	prefix    int
	sent      int
	endPrefix int
	requested atomic.Bool
	phase     pastePhase
	aborted   bool
	overflow  bool
}

func (s *inputStream) write(ctx context.Context, data []byte) error {
	// A failed write or notice can leave a closing marker in the portion
	// already read from the terminal. Teardown cannot read those bytes again.
	defer func() { s.discardBytes(data) }()
	for len(data) != 0 {
		b := data[0]
		data = data[1:]
		if s.phase != typing {
			if err := s.pasted(ctx, b); err != nil {
				return err
			}
			continue
		}
		// Once the complete shortcut was delivered, a nonmatching byte
		// belongs to a fresh input run, not to the old escape sequence.
		if s.sent > 0 && s.sent == s.prefix && b != pasteStart[s.prefix] {
			s.sent, s.prefix = 0, 0
		}
		if s.prefix == 0 && b >= ' ' && b != 127 {
			s.bufferText(b)
			continue
		}
		if err := s.flushText(ctx); err != nil {
			return err
		}
		if err := s.key(ctx, b); err != nil {
			return err
		}
	}
	return nil
}

func (s *inputStream) key(ctx context.Context, b byte) error {
	before := s.prefix
	delimiter := s.opening(b)
	if s.phase == collecting {
		sent := s.sent
		s.sent = 0
		s.closer = ""
		if s.requested.Load() {
			s.closer = pasteEnd
			_, err := io.WriteString(s.dest, pasteStart[sent:])
			return err
		}
		return nil
	}
	// An arrow key or other non-paste escape shares the marker prefix.
	if before != 0 && s.prefix <= before {
		if _, err := io.WriteString(s.dest, pasteStart[s.sent:before]); err != nil {
			return err
		}
		s.sent = 0
	}
	if delimiter {
		return nil
	}
	if _, err := s.dest.Write([]byte{b}); err != nil {
		return err
	}
	return s.typed(ctx, b)
}

func (s *inputStream) opening(b byte) bool {
	if b != pasteStart[s.prefix] {
		s.prefix = 0
	}
	if b != pasteStart[s.prefix] {
		return false
	}
	s.prefix++
	if s.prefix == len(pasteStart) {
		s.phase, s.prefix = collecting, 0
	}
	return true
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
