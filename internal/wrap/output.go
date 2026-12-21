//go:build darwin || linux

package wrap

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// Darwin can wait for the slave's output to drain on close, before Wait
// returns. A stalled outer terminal must not prevent the master being read.
// Keep ordinary files and custom writers lossless and synchronous.
func (r relay) startOutput(workers *sync.WaitGroup, wake *os.File, dest io.Writer) {
	tty, ok := dest.(terminalWriter)
	if !ok {
		workers.Go(func() {
			r.worker(func() error {
				return pump(int(r.master.Fd()), wake, true, func(data []byte) error {
					_, err := dest.Write(data)
					return err
				})
			})
		})
		return
	}
	// At most 64 pump reads (512 KiB). The reader owns the queue;
	// cancellation interrupts a blocked write without closing caller FDs.
	queue := make(chan []byte, 64)
	workers.Go(func() {
		defer close(queue)
		r.worker(func() error {
			return pump(int(r.master.Fd()), wake, true, tty.enqueue(queue))
		})
	})
	workers.Go(func() {
		r.worker(func() error {
			for data := range queue {
				if _, err := tty.Write(data); err != nil {
					return err
				}
			}
			return nil
		})
	})
}

// Give a slow consumer a chance to catch up. If the terminal stays full,
// drop excess output until space returns, not the rest of the session:
// a harness may catch SIGINT and keep running.
func (w terminalWriter) enqueue(queue chan<- []byte) func([]byte) error {
	stalled := false
	return func(data []byte) error {
		if len(queue) < cap(queue) {
			queue <- bytes.Clone(data)
			stalled = false
			return nil
		}
		if !stalled {
			select {
			case queue <- bytes.Clone(data):
			case <-w.stopped:
				stalled = true
			case <-time.After(100 * time.Millisecond):
				stalled = true
			}
		}
		return nil
	}
}

var errOutputStopped = errors.New("igy run: terminal output stalled during shutdown")

type terminalWriter struct {
	stopped <-chan struct{}
	fd      int32
	notice  bool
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
			// Notices are best effort on a saturated terminal. Waiting here
			// would prevent the input worker from reading a second Ctrl-C.
			if w.notice {
				return len(p), nil
			}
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
