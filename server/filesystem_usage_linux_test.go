package server

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestLinuxFilesystemUsageUsesCapacityBlocks(t *testing.T) {
	stat := unix.Statfs_t{Bsize: 1 << 20, Frsize: 4096, Blocks: 100_000_000, Bavail: 25_000_000}
	usage, err := linuxFilesystemUsage(stat)
	if want := (resourceBytes{Used: 75_000_000 * 4096, Total: 100_000_000 * 4096}); err != nil || usage != want {
		t.Fatalf("capacity = %+v, want %+v, err = %v", usage, want, err)
	}
	stat.Frsize = 0
	stat.Bsize = 1024
	usage, err = linuxFilesystemUsage(stat)
	if want := (resourceBytes{Used: 75_000_000 * 1024, Total: 100_000_000 * 1024}); err != nil || usage != want {
		t.Fatalf("fallback capacity = %+v, want %+v, err = %v", usage, want, err)
	}
}
