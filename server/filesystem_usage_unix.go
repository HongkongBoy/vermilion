//go:build darwin || freebsd

package server

import "golang.org/x/sys/unix"

func filesystemUsage(path string) (resourceBytes, error) {
	var stat unix.Statfs_t
	if err := unix.Statfs(path, &stat); err != nil {
		return resourceBytes{}, err
	}
	total := uint64(stat.Bsize) * uint64(stat.Blocks)
	available := uint64(stat.Bsize) * uint64(stat.Bavail)
	return resourceBytes{Used: total - min(total, available), Total: total}, nil
}
