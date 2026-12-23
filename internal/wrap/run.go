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
	cmd := &exec.Cmd{Path: path, Args: append([]string{name}, argv...)}
	cmd.Stdout, cmd.Stderr = slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 1}
	cmd.Env = slices.DeleteFunc(os.Environ(), func(entry string) bool {
		return strings.HasPrefix(entry, "IGY_MASTER_KEY=")
	})
	input, original, err := r.prepare(ctx, cmd, slave)
	if err != nil {
		return 0, err
	}
	// Cover the entire raw interval, including the deferred restoration.
	signals := make(chan os.Signal, 16)
	signal.Notify(signals, unix.SIGWINCH, unix.SIGHUP, unix.SIGINT, unix.SIGTERM, unix.SIGQUIT)
	defer signal.Stop(signals)
	// Return the terminal to the shell before potentially slow exit hooks.
	// A failed Start has no child to report.
	defer func() {
		if cmd.ProcessState != nil && r.Hook != nil {
			err = errors.Join(err, r.Hook.AfterExit(context.WithoutCancel(ctx), code))
		}
	}()
	stream := inputStream{runner: r, dest: master}
	// File.Fd may restore blocking mode. Cache it before the relay makes
	// output nonblocking: stdin and stdout can share a file description.
	fd := -1
	if input != nil {
		control, controlErr := r.controlFD(input)
		if controlErr != nil {
			return 0, controlErr
		}
		fd = int(input.Fd())
		if _, err = term.MakeRaw(fd); err != nil {
			return 0, err
		}
		defer func() {
			err = errors.Join(err, writeMode(control, disablePaste), unix.IoctlSetTermios(fd, setMode, original))
		}()
		if err = writeMode(control, enablePaste); err != nil {
			return 0, err
		}
	}
	if err = cmd.Start(); err != nil {
		return 0, err
	}
	closeErr := slave.Close()
	slave = nil
	bridge := relay{input: fd, stream: &stream, master: master, stop: stop}
	code, err = bridge.serve(lifetime, cmd, signals)
	return code, errors.Join(err, closeErr)
}

func (r *Runner) prepare(ctx context.Context, cmd *exec.Cmd, slave *os.File) (*os.File, *unix.Termios, error) {
	f, state, err := r.terminal()
	if err != nil {
		return nil, nil, err
	}
	if f != nil {
		args, maskErr := r.maskInputs(ctx, cmd.Args[1:])
		if maskErr != nil {
			return nil, nil, maskErr
		}
		copy(cmd.Args[1:], args)
		cmd.Stdin = slave
		return f, state, errors.Join(pty.InheritSize(f, slave),
			unix.IoctlSetTermios(int(slave.Fd()), setMode, state))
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
	// All of these bytes are available before Start. An alias detected in
	// the pipe also protects earlier operands, and vice versa.
	safe, err := r.maskInputs(ctx, append(cmd.Args[1:], string(data)))
	clear(data)
	if err != nil {
		return nil, nil, err
	}
	copy(cmd.Args[1:], safe)
	cmd.Stdin = strings.NewReader(safe[len(safe)-1])
	return nil, nil, nil
}

func (r *Runner) terminal() (*os.File, *unix.Termios, error) {
	if f, ok := r.Input.(*os.File); ok {
		state, err := unix.IoctlGetTermios(int(f.Fd()), getMode)
		if err == nil {
			return f, state, nil
		}
		if !errors.Is(err, unix.ENOTTY) && !errors.Is(err, unix.ENODEV) {
			return nil, nil, err
		}
	}
	return nil, nil, nil
}
