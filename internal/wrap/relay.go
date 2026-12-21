//go:build darwin || linux

package wrap

import (
	"context"
	"errors"
	"io"
	"math"
	"os"
	"os/exec"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

type relay struct {
	stream *inputStream
	master *os.File
	stop   context.CancelCauseFunc
	input  int
}

var errWorkerPanic = errors.New("igy run: terminal relay failed")

// Only the owner reaps the child and restores the terminal. Never format a
// panic value from a stream: it can contain input or harness output.
func (r relay) worker(work func() error) {
	defer func() {
		if recover() != nil {
			r.stop(errWorkerPanic)
		}
	}()
	if err := work(); err != nil && !errors.Is(err, errOutputStopped) {
		r.stop(err)
	}
}

func (r relay) readInput(ctx context.Context, wake *os.File) (err error) {
	if r.input < 0 {
		return nil
	}
	defer func() { err = errors.Join(err, r.stream.finish()) }()
	return r.pump(wake, false, func(data []byte) error {
		if len(data) == 0 {
			return r.stream.flushText(ctx)
		}
		return r.stream.write(ctx, data)
	})
}

func (r relay) serve(ctx context.Context, cmd *exec.Cmd, signals <-chan os.Signal) (code int, err error) {
	wake, wakeWriter, err := os.Pipe()
	if err != nil {
		killErr := cmd.Process.Kill()
		return exitStatus(cmd.Wait(), errors.Join(err, killErr))
	}
	defer func() { err = errors.Join(err, wake.Close()) }()
	outputCtx, stopOutput := context.WithCancel(ctx)
	defer stopOutput()
	local := *r.stream.runner
	r.stream.runner = &local
	for _, dest := range []*io.Writer{&local.Output, &local.Notices} {
		restore, setupErr := watchTerminal(outputCtx, dest)
		if setupErr != nil {
			killErr := cmd.Process.Kill()
			return exitStatus(cmd.Wait(), errors.Join(setupErr, killErr, wakeWriter.Close()))
		}
		defer func() { err = errors.Join(err, restore()) }()
	}
	if tty, ok := local.Notices.(terminalWriter); ok {
		tty.notice = true
		local.Notices = tty
	}
	var workers sync.WaitGroup
	workers.Go(func() { r.worker(func() error { return r.readInput(ctx, wake) }) })
	r.startOutput(&workers, wake, local.Output)
	wait := make(chan error, 1)
	go func() { wait <- cmd.Wait() }()
	cancelled := ctx.Done()
	for {
		select {
		case <-cancelled:
			cancelled = nil
			if killErr := cmd.Process.Kill(); killErr != nil && !errors.Is(killErr, os.ErrProcessDone) {
				err = killErr
			}
		case sig := <-signals:
			if sig == unix.SIGTERM || sig == unix.SIGHUP {
				stopOutput()
			}
			if sendErr := r.forward(cmd.Process, sig); sendErr != nil && !errors.Is(sendErr, os.ErrProcessDone) {
				r.stop(sendErr)
			}
		case waitErr := <-wait:
			stopOutput()
			closeErr := wakeWriter.Close()
			workers.Wait()
			bridgeErr := errors.Join(err, closeErr, context.Cause(ctx))
			return exitStatus(waitErr, bridgeErr)
		}
	}
}

func (r relay) forward(process *os.Process, sig os.Signal) error {
	if sig != unix.SIGWINCH {
		return process.Signal(sig)
	}
	if r.input < 0 {
		return nil
	}
	size, err := unix.IoctlGetWinsize(r.input, unix.TIOCGWINSZ)
	if err != nil {
		return err
	}
	return unix.IoctlSetWinsize(int(r.master.Fd()), unix.TIOCSWINSZ, size)
}

// Closing wake's writer interrupts an idle terminal read without closing
// the caller's stdin. Drain already readable child output after Wait.
func (r relay) pump(wake *os.File, drain bool, consume func([]byte) error) error {
	fd := r.input
	if drain {
		fd = int(r.master.Fd())
	}
	stop := wake.Fd()
	if fd < 0 || fd > math.MaxInt32 || stop > math.MaxInt32 {
		return unix.EBADF
	}
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}, {Fd: int32(stop), Events: unix.POLLIN}}
	var buf [8192]byte
	defer clear(buf[:])
	for {
		err := r.poll(fds, drain, consume)
		switch {
		case errors.Is(err, unix.EINTR):
			continue
		case err != nil:
			return err
		case fds[1].Revents != 0 && (!drain || fds[0].Revents == 0):
			return nil
		}
		n, err := readChunk(fd, buf[:], drain)
		if err != nil || n == 0 {
			return err
		}
		if n > 0 {
			if consumeErr := consume(buf[:n]); consumeErr != nil {
				return consumeErr
			}
		}
	}
}

// Any partial opener may be a shortcut (e.g. Alt+[). After an idle gap
// release only new bytes, retaining the match for a delayed paste. Even
// an unframed child keeps keys already delivered; they cannot be retracted.
func (r relay) poll(fds []unix.PollFd, drain bool, consume func([]byte) error) error {
	s := r.stream
	switch {
	case !drain && (len(s.burst) != 0 || s.overflow):
		n, err := unix.Poll(fds, burstIdleMillis)
		if n != 0 || err != nil {
			return err
		}
		// No input and no shutdown wake: finish the pending text only.
		if err = consume(nil); err != nil {
			return err
		}
	case !drain && s.prefix > s.sent:
		n, err := unix.Poll(fds, 50)
		if n != 0 || err != nil {
			return err
		}
		if _, err = io.WriteString(s.dest, pasteStart[s.sent:s.prefix]); err != nil {
			return err
		}
		s.sent = s.prefix
	}
	_, err := unix.Poll(fds, -1)
	return err
}

func readChunk(fd int, data []byte, drain bool) (int, error) {
	n, err := unix.Read(fd, data)
	switch {
	case errors.Is(err, unix.EINTR), errors.Is(err, unix.EAGAIN):
		return -1, nil // retry poll, not EOF
	case drain && errors.Is(err, unix.EIO):
		return 0, nil
	default:
		return n, err
	}
}

func exitStatus(waitErr, relayErr error) (int, error) {
	if waitErr == nil {
		return 0, relayErr
	}
	var exit *exec.ExitError
	if !errors.As(waitErr, &exit) {
		return 0, errors.Join(waitErr, relayErr)
	}
	if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		return 128 + int(status.Signal()), relayErr
	}
	return exit.ExitCode(), relayErr
}
