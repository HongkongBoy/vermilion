//go:build windows

package server

import (
	"syscall"
	"unsafe"
)

var procGetSystemTimes = syscall.NewLazyDLL("kernel32.dll").NewProc("GetSystemTimes")

type winFileTime struct {
	Low  uint32
	High uint32
}

func (f winFileTime) uint64() uint64 { return uint64(f.High)<<32 | uint64(f.Low) }

// readPlatformCPUCounters samples Windows CPU counters via kernel32!GetSystemTimes.
// Kernel time includes idle time, so total = kernel + user and idle = idle — the
// same shape cpuPercentBetween expects for Linux /proc/stat counters.
func readPlatformCPUCounters() (cpuCounters, bool) {
	var idle, kernel, user winFileTime
	r1, _, _ := procGetSystemTimes.Call(
		uintptr(unsafe.Pointer(&idle)),
		uintptr(unsafe.Pointer(&kernel)),
		uintptr(unsafe.Pointer(&user)),
	)
	if r1 == 0 {
		return cpuCounters{}, false
	}
	return cpuCounters{total: kernel.uint64() + user.uint64(), idle: idle.uint64()}, true
}
