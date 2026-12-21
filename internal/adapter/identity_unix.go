//go:build unix

package adapter

import (
	"fmt"
	"os"
	"syscall"
)

func identity(f *os.File) (fileID, error) {
	info, err := f.Stat()
	if err != nil {
		return fileID{}, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fileID{}, ErrChanged
	}
	return fileID{Device: fmt.Sprintf("dev:%d", stat.Dev), Inode: stat.Ino}, nil
}
