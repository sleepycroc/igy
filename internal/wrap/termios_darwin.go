package wrap

import "golang.org/x/sys/unix"

const (
	getMode = unix.TIOCGETA
	setMode = unix.TIOCSETA
)

func flushOutput(fd int) error {
	const fWrite = 2 // BSD FWRITE; keep unread input protected.
	return unix.IoctlSetPointerInt(fd, unix.TIOCFLUSH, fWrite)
}
