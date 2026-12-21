//go:build darwin || linux

package wrap

import (
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

const (
	enablePaste  = "\x1b[?2004h"
	disablePaste = "\x1b[?2004l"
)

// The mode belongs to the terminal supplying input, even when the harness
// output is redirected. A read-only stdin needs a matching writable tty.
func (r *Runner) controlFD(input *os.File) (int, error) {
	flags, err := unix.FcntlInt(input.Fd(), unix.F_GETFL, 0)
	if err != nil {
		return -1, err
	}
	if flags&unix.O_ACCMODE != unix.O_RDONLY {
		return int(input.Fd()), nil
	}
	info, err := input.Stat()
	if err != nil {
		return -1, err
	}
	for _, stream := range []io.Writer{r.Output, r.Notices} {
		if file, ok := stream.(*os.File); ok {
			if other, statErr := file.Stat(); statErr == nil && os.SameFile(info, other) {
				return int(file.Fd()), nil
			}
		}
	}
	return -1, errors.New("igy run: cannot control paste mode on read-only terminal")
}

// The relay never queues these writes. If a stopped reader has filled the
// tty, discard pending display bytes and retry the complete escape sequence.
func writeMode(fd int, mode string) (err error) {
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if err != nil {
		return err
	}
	if flags&unix.O_NONBLOCK == 0 {
		if err = unix.SetNonblock(fd, true); err != nil {
			return err
		}
		defer func() { err = errors.Join(err, unix.SetNonblock(fd, false)) }()
	}
	flushed := false
	for {
		n, writeErr := unix.Write(fd, []byte(mode))
		switch {
		case errors.Is(writeErr, unix.EINTR):
			continue
		case writeErr != nil && !errors.Is(writeErr, unix.EAGAIN):
			return writeErr
		case n == len(mode):
			return nil
		case flushed:
			return io.ErrShortWrite
		}
		if err = flushOutput(fd); err != nil {
			return err
		}
		flushed = true
	}
}
