//go:build darwin || linux

package wrap

import (
	"errors"
	"math"

	"golang.org/x/sys/unix"
)

// A flush alone frees queue space for a blocked master write to resume
// under ECHO. Neither elapsed time nor an idle gap ends a bracketed paste.
func (s *inputStream) discardTail(fd int) error {
	if fd < 0 || fd > math.MaxInt32 {
		return unix.EBADF
	}
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	var buf [8192]byte
	defer clear(buf[:])
	for {
		timeout := 0
		switch {
		case s.phase != typing && !s.aborted:
			timeout = -1
		case s.aborted || s.prefix != 0:
			// Allow an isolated escape key or an explicitly aborted write
			// to settle without requiring another delimiter.
			timeout = 100
		}
		n, err := unix.Poll(fds, timeout)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || n == 0 || fds[0].Revents&unix.POLLIN == 0 {
			return err
		}
		n, err = unix.Read(fd, buf[:])
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || n == 0 {
			return err
		}
		s.discardBytes(buf[:n])
	}
}
