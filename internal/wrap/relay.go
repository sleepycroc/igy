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

	"github.com/creack/pty"
	"golang.org/x/sys/unix"
)

type relay struct {
	input  *os.File
	stream *inputStream
	master *os.File
	stop   context.CancelCauseFunc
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
	if r.input == nil {
		return nil
	}
	defer func() { err = errors.Join(err, r.stream.finish()) }()
	return pump(r.input, wake, false, func(data []byte) error { return r.stream.write(ctx, data) })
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
	var workers sync.WaitGroup
	workers.Go(func() { r.worker(func() error { return r.readInput(ctx, wake) }) })
	workers.Go(func() {
		r.worker(func() error {
			output := local.Output
			return pump(r.master, wake, true, func(data []byte) error {
				_, writeErr := output.Write(data)
				if errors.Is(writeErr, errOutputStopped) {
					// Darwin can wait for the slave's output to drain on
					// close. Keep reading even if the outer reader is gone.
					output = io.Discard
					return nil
				}
				return writeErr
			})
		})
	})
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
	if r.input == nil {
		return nil
	}
	return pty.InheritSize(r.input, r.master)
}

// Closing wake's writer interrupts an idle terminal read without closing
// the caller's stdin. Drain already readable child output after Wait.
func pump(src, wake *os.File, drain bool, consume func([]byte) error) error {
	fd, stop := src.Fd(), wake.Fd()
	if fd > math.MaxInt32 || stop > math.MaxInt32 {
		return unix.EBADF
	}
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}, {Fd: int32(stop), Events: unix.POLLIN}}
	var buf [8192]byte
	defer clear(buf[:])
	for {
		_, err := unix.Poll(fds, -1)
		switch {
		case errors.Is(err, unix.EINTR):
			continue
		case err != nil:
			return err
		case fds[1].Revents != 0 && (!drain || fds[0].Revents == 0):
			return nil
		}
		n, err := src.Read(buf[:])
		if n > 0 {
			if consumeErr := consume(buf[:n]); consumeErr != nil {
				return consumeErr
			}
		}
		switch {
		case errors.Is(err, io.EOF), drain && errors.Is(err, unix.EIO):
			return nil
		case err != nil:
			return err
		}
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
