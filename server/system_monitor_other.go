//go:build !windows

package server

import "os"

// readPlatformCPUCounters reads Linux /proc/stat CPU counters.
func readPlatformCPUCounters() (cpuCounters, bool) {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return cpuCounters{}, false
	}
	return readCPUCounters(string(data))
}
