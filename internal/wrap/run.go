//go:build (darwin || linux) && cgo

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

	"golang.org/x/sys/unix"
)

// Supported reports whether the native PTY library is available in this build.
const Supported = true

// Run returns the child's shell exit code separately from wrapper errors.
func (r *Runner) Run(ctx context.Context, name string, argv []string) (code int, err error) {
	path, err := exec.LookPath(name)
	if err != nil {
		return 0, err
	}
	args, err := r.args(ctx, name, argv)
	if err != nil {
		return 0, err
	}
	p, err := openTerminal()
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, p.master.Close()) }()
	defer func() {
		if p.slave != nil {
			err = errors.Join(err, p.slave.Close())
		}
	}()
	lifetime, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	cmd := &exec.Cmd{Path: path, Args: append([]string{name}, args...)}
	cmd.Stdout, cmd.Stderr = p.slave, p.slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 1}
	cmd.Env = slices.DeleteFunc(os.Environ(), func(entry string) bool {
		return strings.HasPrefix(entry, "IGY_MASTER_KEY=")
	})
	input, original, err := r.prepare(ctx, cmd, p)
	if err != nil {
		return 0, err
	}
	if input != nil {
		defer func() { err = errors.Join(err, original.apply(input)) }()
	}
	signals := make(chan os.Signal, 16)
	signal.Notify(signals, unix.SIGWINCH, unix.SIGHUP, unix.SIGINT, unix.SIGTERM, unix.SIGQUIT)
	defer signal.Stop(signals)
	if input != nil {
		if err = resize(input, p.slave); err != nil {
			return 0, err
		}
	}
	if err = cmd.Start(); err != nil {
		return 0, err
	}
	closeErr := p.slave.Close()
	p.slave = nil
	bridge := relay{runner: r, input: input, master: p.master, stop: stop}
	code, err = bridge.serve(lifetime, cmd, signals)
	if r.Hook != nil {
		err = errors.Join(err, r.Hook.AfterExit(context.WithoutCancel(ctx), code))
	}
	return code, errors.Join(err, closeErr)
}

func (r *Runner) prepare(ctx context.Context, cmd *exec.Cmd, p terminal) (*os.File, mode, error) {
	if f, ok := r.Input.(*os.File); ok {
		m, err := terminalMode(f)
		if err == nil {
			cmd.Stdin = p.slave
			return f, m, enterRaw(f, p.slave, m)
		}
		if !errors.Is(err, unix.ENOTTY) && !errors.Is(err, unix.ENODEV) {
			return nil, m, err
		}
	}
	// Give piped prompts normal EOF semantics, not canonical PTY line
	// discipline (which interprets control bytes and truncates long lines).
	data, err := io.ReadAll(io.LimitReader(r.Input, maxInput+1))
	if err != nil {
		return nil, mode{}, err
	}
	if len(data) > maxInput {
		return nil, mode{}, errInputLimit
	}
	safe, err := r.mask(ctx, string(data))
	clear(data)
	cmd.Stdin = strings.NewReader(safe)
	return nil, mode{}, err
}

func enterRaw(input, slave *os.File, m mode) error {
	if err := m.apply(slave); err != nil {
		return err
	}
	return m.raw().apply(input)
}
