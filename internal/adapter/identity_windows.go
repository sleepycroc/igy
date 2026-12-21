package adapter

import (
	"os"
	"strconv"
	"syscall"
)

func identity(f *os.File) (fileID, error) {
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &info); err != nil {
		return fileID{}, err
	}
	return fileID{
		Device: strconv.FormatUint(uint64(info.VolumeSerialNumber), 10),
		Inode:  uint64(info.FileIndexHigh)<<32 | uint64(info.FileIndexLow),
	}, nil
}
