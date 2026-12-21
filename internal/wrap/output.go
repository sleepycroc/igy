//go:build darwin || linux

package wrap

import (
	"context"
	"errors"
	"io"
	"math"
	"os"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

var errOutputStopped = errors.New("igy run: terminal output stalled during shutdown")

type terminalWriter struct {
	stopped <-chan struct{}
	fd      int32
}

// stdout and stderr may share a file description. Only the first change
// owns the reset, after both workers have joined.
func watchTerminal(ctx context.Context, dest *io.Writer) (func() error, error) {
	unchanged := func() error { return nil }
	file, ok := (*dest).(*os.File)
	if !ok || !term.IsTerminal(int(file.Fd())) {
		return unchanged, nil
	}
	fd := file.Fd()
	if fd > math.MaxInt32 {
		return nil, unix.EBADF
	}
	flags, err := unix.FcntlInt(fd, unix.F_GETFL, 0)
	if err != nil {
		return nil, err
	}
	*dest = terminalWriter{fd: int32(fd), stopped: ctx.Done()}
	if flags&unix.O_NONBLOCK != 0 {
		return unchanged, nil
	}
	if err = unix.SetNonblock(int(fd), true); err != nil {
		return nil, err
	}
	return func() error { return unix.SetNonblock(int(fd), false) }, nil
}

func (w terminalWriter) Write(p []byte) (int, error) {
	written := 0
	for written < len(p) {
		n, err := unix.Write(int(w.fd), p[written:])
		if n > 0 {
			written += n
		}
		switch {
		case errors.Is(err, unix.EINTR):
			continue
		case errors.Is(err, unix.EAGAIN):
			if waitErr := w.wait(); waitErr != nil {
				return written, waitErr
			}
		case err != nil:
			return written, err
		case n == 0:
			return written, io.ErrShortWrite
		}
	}
	return written, nil
}

func (w terminalWriter) wait() error {
	fds := []unix.PollFd{{Fd: w.fd, Events: unix.POLLOUT}}
	for {
		n, err := unix.Poll(fds, 100)
		if n > 0 || (err != nil && !errors.Is(err, unix.EINTR)) {
			return err
		}
		select {
		case <-w.stopped:
			return errOutputStopped
		default:
		}
	}
}
