//go:build (darwin || linux) && cgo

package wrap

/*
#ifdef __APPLE__
#include <util.h>
#else
#include <pty.h>
#endif
#cgo linux LDFLAGS: -lutil
#include <termios.h>
*/
import "C"

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

type terminal struct{ master, slave *os.File }

func openTerminal() (terminal, error) {
	var m, s C.int
	// openpty does not offer O_CLOEXEC. Serialize the two fcntls with
	// Go's fork/exec path so another child cannot inherit the handles.
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	rc, err := C.openpty(&m, &s, nil, nil, nil)
	if rc != 0 {
		return terminal{}, err
	}
	unix.CloseOnExec(int(m))
	unix.CloseOnExec(int(s))
	if err = unix.SetNonblock(int(m), true); err != nil {
		return terminal{}, errors.Join(err, unix.Close(int(m)), unix.Close(int(s)))
	}
	return terminal{os.NewFile(uintptr(m), "pty master"), os.NewFile(uintptr(s), "pty slave")}, nil
}

type mode C.struct_termios

func terminalMode(f *os.File) (mode, error) {
	var t C.struct_termios
	rc, err := C.tcgetattr(C.int(f.Fd()), &t)
	if rc != 0 {
		return mode{}, err
	}
	return mode(t), nil
}

func (m mode) raw() mode {
	t := C.struct_termios(m)
	C.cfmakeraw(&t)
	return mode(t)
}

func (m mode) apply(f *os.File) error {
	t := C.struct_termios(m)
	rc, err := C.tcsetattr(C.int(f.Fd()), C.TCSANOW, &t)
	if rc != 0 {
		return err
	}
	return nil
}

func resize(from, to *os.File) error {
	size, err := unix.IoctlGetWinsize(int(from.Fd()), unix.TIOCGWINSZ)
	if err != nil {
		return err
	}
	return unix.IoctlSetWinsize(int(to.Fd()), unix.TIOCSWINSZ, size)
}
