package wrap

import "golang.org/x/sys/unix"

const (
	getMode = unix.TIOCGETA
	setMode = unix.TIOCSETA
)

func flushInput(fd int) error {
	const fRead = 1 // TIOCFLUSH takes a pointer to the BSD FREAD mask.
	return unix.IoctlSetPointerInt(fd, unix.TIOCFLUSH, fRead)
}
