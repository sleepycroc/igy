// Package wrap runs a harness behind igy's user-input masking boundary.
package wrap

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"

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

// These options consume the following operand, rather than a user prompt.
// In particular -c takes a config value in Codex but is a switch in Claude.
var optionOperands = map[string][]string{
	"claude": {
		"--model", "--settings", "--output-format", "--input-format", "--permission-mode", "--session-id",
		"--agent", "--effort", "--name", "-n", "--plugin-dir", "--setting-sources", "--debug-file",
	},
	"codex": {
		"--model", "-m", "--sandbox", "-s", "--cd", "-C", "--config", "-c", "--profile", "-p",
		"--enable", "--disable", "--local-provider", "--output-last-message", "-o", "--output-schema",
	},
}

// Flags can precede the positional prompt (including before -p). Leave
// known option operands alone; mask ambiguous positional candidates.
func (r *Runner) args(ctx context.Context, name string, args []string) ([]string, error) {
	args = slices.Clone(args)
	start := 0
	harness := filepath.Base(name)
	switch harness {
	case "claude":
		if !slices.Contains(args, "-p") && !slices.Contains(args, "--print") {
			return args, nil
		}
	case "codex":
		start = slices.Index(args, "exec") + 1
		if start == 0 {
			return args, nil
		}
	default:
		return args, nil
	}
	options := true
	for i := start; i < len(args); i++ {
		arg := args[i]
		switch {
		case options && arg == "--":
			options = false
		case options && slices.Contains(optionOperands[harness], arg):
			i++
		case options && strings.HasPrefix(arg, "-"):
		default:
			// Mask each remaining positional candidate, not just the last
			// argument (it might be followed by another flag).
			safe, err := r.mask(ctx, arg)
			if err != nil {
				return nil, err
			}
			args[i] = safe
		}
	}
	return args, nil
}

type inputStream struct {
	runner *Runner
	dest   io.Writer
	paste  []byte
	line   []byte
	prefix int
	inside bool
}

func (s *inputStream) write(ctx context.Context, data []byte) error {
	for _, b := range data {
		if s.inside {
			if err := s.pasted(ctx, b); err != nil {
				return err
			}
			continue
		}
		// Opening delimiter bytes are safe and go out immediately, so a
		// standalone Escape key never waits for another read.
		if _, err := s.dest.Write([]byte{b}); err != nil {
			return err
		}
		if b == pasteStart[s.prefix] {
			s.prefix++
			if s.prefix == len(pasteStart) {
				s.inside, s.prefix = true, 0
			}
			continue
		}
		s.prefix = 0
		if b == pasteStart[0] {
			s.prefix = 1
			continue
		}
		if err := s.typed(ctx, b); err != nil {
			return err
		}
	}
	return nil
}

func (s *inputStream) pasted(ctx context.Context, b byte) error {
	s.paste = append(s.paste, b)
	if len(s.paste) > maxInput {
		return errInputLimit
	}
	if !slices.Equal(s.paste[max(0, len(s.paste)-len(pasteEnd)):], []byte(pasteEnd)) {
		return nil
	}
	text, err := s.runner.mask(ctx, string(s.paste[:len(s.paste)-len(pasteEnd)]))
	clear(s.paste)
	s.paste, s.inside = nil, false
	if err != nil {
		return err
	}
	_, err = io.WriteString(s.dest, text+pasteEnd)
	return err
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
