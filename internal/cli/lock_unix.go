//go:build unix

package cli

import (
	"os"

	"golang.org/x/sys/unix"
)

func lockSetup(file *os.File) error {
	return unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
}
