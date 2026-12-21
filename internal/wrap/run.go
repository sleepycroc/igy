//go:build darwin || linux

package wrap

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strings"
	"syscall"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// Supported reports whether the wrapper supports this operating system.
const Supported = true

// Run returns the child's shell exit code separately from wrapper errors.
func (r *Runner) Run(ctx context.Context, name string, argv []string) (code int, err error) {
	path, err := exec.LookPath(name)
	if err != nil {
		return 0, err
	}
	args, err := r.args(ctx, argv)
	if err != nil {
		return 0, err
	}
	master, slave, err := pty.Open()
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, master.Close()) }()
	defer func() {
		if slave != nil {
			err = errors.Join(err, slave.Close())
		}
	}()
	lifetime, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	cmd := &exec.Cmd{Path: path, Args: append([]string{name}, args...)}
	cmd.Stdout, cmd.Stderr = slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 1}
	cmd.Env = slices.DeleteFunc(os.Environ(), func(entry string) bool {
		return strings.HasPrefix(entry, "IGY_MASTER_KEY=")
	})
	input, original, err := r.prepare(ctx, cmd, slave)
	if err != nil {
		return 0, err
	}
	if input != nil {
		// TCSAFLUSH discards unread raw bytes in the same kernel operation
		// that restores ECHO/ICANON. A separate drain would race new input.
		defer func() { err = errors.Join(err, unix.IoctlSetTermios(int(input.Fd()), setModeFlushInput, original)) }()
	}
	signals := make(chan os.Signal, 16)
	signal.Notify(signals, unix.SIGWINCH, unix.SIGHUP, unix.SIGINT, unix.SIGTERM, unix.SIGQUIT)
	defer signal.Stop(signals)
	if input != nil {
		if err = pty.InheritSize(input, slave); err != nil {
			return 0, err
		}
	}
	if err = cmd.Start(); err != nil {
		return 0, err
	}
	closeErr := slave.Close()
	slave = nil
	bridge := relay{runner: r, input: input, master: master, stop: stop}
	code, err = bridge.serve(lifetime, cmd, signals)
	if r.Hook != nil {
		err = errors.Join(err, r.Hook.AfterExit(context.WithoutCancel(ctx), code))
	}
	return code, errors.Join(err, closeErr)
}

func (r *Runner) prepare(ctx context.Context, cmd *exec.Cmd, slave *os.File) (*os.File, *unix.Termios, error) {
	if f, ok := r.Input.(*os.File); ok {
		state, err := unix.IoctlGetTermios(int(f.Fd()), getMode)
		if err == nil {
			cmd.Stdin = slave
			return enterRaw(f, slave, state)
		}
		if !errors.Is(err, unix.ENOTTY) && !errors.Is(err, unix.ENODEV) {
			return nil, nil, err
		}
	}
	// Give piped prompts normal EOF semantics, not canonical PTY line
	// discipline (which interprets control bytes and truncates long lines).
	data, err := io.ReadAll(io.LimitReader(r.Input, maxInput+1))
	if err != nil {
		return nil, nil, err
	}
	if len(data) > maxInput {
		return nil, nil, errInputLimit
	}
	safe, err := r.mask(ctx, string(data))
	clear(data)
	cmd.Stdin = strings.NewReader(safe)
	return nil, nil, err
}

func enterRaw(input, slave *os.File, state *unix.Termios) (*os.File, *unix.Termios, error) {
	if err := unix.IoctlSetTermios(int(slave.Fd()), setMode, state); err != nil {
		return nil, nil, err
	}
	_, err := term.MakeRaw(int(input.Fd()))
	return input, state, err
}
