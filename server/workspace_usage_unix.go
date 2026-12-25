//go:build linux || darwin || freebsd

package server

import (
	"io/fs"
	"math"
	"os"
	"syscall"
)

func workspaceEntryAllocation(_ *os.Root, _ string, info fs.FileInfo) (workspaceAllocation, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Blocks < 0 || uint64(stat.Blocks) > math.MaxUint64/512 {
		return workspaceAllocation{}, fs.ErrInvalid
	}
	// st_blocks measures actual allocation in 512-byte units, including sparse files correctly.
	result := workspaceAllocation{bytes: uint64(stat.Blocks) * 512}
	if stat.Nlink > 1 && !info.IsDir() {
		result.id = &workspaceFileID{device: uint64(stat.Dev), inode: uint64(stat.Ino)}
	}
	return result, nil
}
