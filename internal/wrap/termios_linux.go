package wrap

import "golang.org/x/sys/unix"

const (
	getMode           = unix.TCGETS
	setMode           = unix.TCSETS
	setModeFlushInput = unix.TCSETSF
)
