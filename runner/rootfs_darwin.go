//go:build darwin

package runner

import "syscall"

func rootFilesystemReadOnly() (bool, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs("/", &stat); err != nil {
		return false, err
	}
	return stat.Flags&0x1 != 0, nil
}
