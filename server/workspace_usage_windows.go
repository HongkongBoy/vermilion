package server

import (
	"io/fs"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

type windowsWorkspaceFileInfo struct {
	allocationSize int64
	endOfFile      int64
	links          uint32
	deletePending  uint8
	directory      uint8
	_              [2]byte
}

func workspaceEntryAllocation(root *os.Root, name string, info fs.FileInfo) (workspaceAllocation, error) {
	if info.Mode()&os.ModeSymlink != 0 {
		return workspaceAllocation{}, nil
	}
	file, err := root.Open(name)
	if err != nil {
		return workspaceAllocation{}, err
	}
	defer closeWorkspaceFile(file)
	var stats windowsWorkspaceFileInfo
	handle := windows.Handle(file.Fd())
	if err := windows.GetFileInformationByHandleEx(handle, windows.FileStandardInfo,
		(*byte)(unsafe.Pointer(&stats)), uint32(unsafe.Sizeof(stats))); err != nil {
		return workspaceAllocation{}, err
	}
	if stats.allocationSize < 0 {
		return workspaceAllocation{}, fs.ErrInvalid
	}
	result := workspaceAllocation{bytes: uint64(stats.allocationSize)}
	if stats.links > 1 && !info.IsDir() {
		var identity windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(handle, &identity); err != nil {
			return workspaceAllocation{}, err
		}
		result.id = &workspaceFileID{
			device: uint64(identity.VolumeSerialNumber),
			inode:  uint64(identity.FileIndexHigh)<<32 | uint64(identity.FileIndexLow),
		}
	}
	return result, nil
}
