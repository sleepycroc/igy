//go:build darwin || linux

package wrap

import (
	"errors"
	"math"
	"time"

	"golang.org/x/sys/unix"
)

// A flush alone frees queue space for a blocked master write to resume
// under ECHO. Keep reading in raw mode until delivery goes quiet, including
// the newline after a closing marker. Bound teardown even for a missing
// marker or a continuously writing peer.
func discardTail(fd int, pending bool) error {
	if fd < 0 || fd > math.MaxInt32 {
		return unix.EBADF
	}
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	var buf [8192]byte
	defer clear(buf[:])
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		timeout := 0
		if pending {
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
		pending = true
	}
	return nil
}
