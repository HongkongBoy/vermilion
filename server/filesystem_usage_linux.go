package server

import (
	"errors"
	"math"

	"golang.org/x/sys/unix"
)

func filesystemUsage(path string) (resourceBytes, error) {
	var stat unix.Statfs_t
	if err := unix.Statfs(path, &stat); err != nil {
		return resourceBytes{}, err
	}
	return linuxFilesystemUsage(stat)
}

func linuxFilesystemUsage(stat unix.Statfs_t) (resourceBytes, error) {
	// Linux filesystems can advertise a larger preferred I/O size in Bsize.
	// The capacity counters are in Frsize units when the filesystem reports it.
	blockSize := int64(stat.Frsize)
	if blockSize <= 0 {
		blockSize = int64(stat.Bsize)
	}
	if blockSize <= 0 || stat.Blocks > math.MaxUint64/uint64(blockSize) {
		return resourceBytes{}, errors.New("invalid filesystem block size or capacity")
	}
	total := stat.Blocks * uint64(blockSize)
	available := min(stat.Blocks, stat.Bavail) * uint64(blockSize)
	return resourceBytes{Used: total - available, Total: total}, nil
}
