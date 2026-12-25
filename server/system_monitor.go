package server

import (
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	systemMonitorInterval    = 3 * time.Second
	systemMonitorMaxAge      = 30 * time.Second
	workspaceMonitorInterval = 30 * time.Second
	workspaceMonitorMaxAge   = 2 * time.Minute
)

type resourceBytes struct {
	Used  uint64 `json:"used"`
	Total uint64 `json:"total"`
}

type systemMonitorSample struct {
	CPUPercent         *float64  `json:"cpu_percent"`
	MemoryUsedBytes    *uint64   `json:"memory_used_bytes"`
	WorkspaceUsedBytes *uint64   `json:"workspace_used_bytes"`
	SandboxCount       *int      `json:"sandbox_count"`
	ObservedAt         time.Time `json:"observed_at"`
}

type systemWorkspaceSample struct {
	usage      uint64
	observedAt time.Time
}

type cpuCounters struct {
	total, idle uint64
}

func readCPUCounters(data string) (cpuCounters, bool) {
	line, _, _ := strings.Cut(data, "\n")
	fields := strings.Fields(line)
	if len(fields) < 5 || fields[0] != "cpu" {
		return cpuCounters{}, false
	}
	var result cpuCounters
	// Linux includes guest time in user/nice, so count only the first eight fields.
	for i, field := range fields[1:min(len(fields), 9)] {
		value, err := strconv.ParseUint(field, 10, 64)
		if err != nil {
			return cpuCounters{}, false
		}
		result.total += value
		if i == 3 || i == 4 {
			result.idle += value
		}
	}
	return result, true
}

func cpuPercentBetween(previous, current cpuCounters) *float64 {
	if previous.total == 0 || current.total <= previous.total || current.idle < previous.idle {
		return nil
	}
	total, idle := current.total-previous.total, current.idle-previous.idle
	if idle > total {
		return nil
	}
	percent := 100 * float64(total-idle) / float64(total)
	return &percent
}

func (s *Server) sampleSystemMonitor() {
	ticker := time.NewTicker(systemMonitorInterval)
	defer ticker.Stop()
	var previous cpuCounters
	for {
		sample := &systemMonitorSample{ObservedAt: time.Now()}
		if data, err := os.ReadFile("/proc/stat"); err == nil {
			if current, ok := readCPUCounters(string(data)); ok {
				sample.CPUPercent = cpuPercentBetween(previous, current)
				previous = current
			}
		}
		s.systemMonitor.Store(sample)
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Server) sampleSystemWorkspace() {
	ticker := time.NewTicker(workspaceMonitorInterval)
	defer ticker.Stop()
	for {
		if usage, err := s.m.workspaceDiskUsage(s.ctx); err == nil {
			s.systemWorkspace.Store(&systemWorkspaceSample{usage: usage, observedAt: time.Now()})
		}
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Server) getSystemMonitor(w http.ResponseWriter, _ *http.Request) {
	var sample systemMonitorSample
	now := time.Now()
	if latest := s.systemMonitor.Load(); latest != nil && now.Sub(latest.ObservedAt) <= systemMonitorMaxAge {
		sample = *latest
	}
	if disk := s.systemWorkspace.Load(); disk != nil && now.Sub(disk.observedAt) <= workspaceMonitorMaxAge {
		sample.WorkspaceUsedBytes = &disk.usage
		if disk.observedAt.After(sample.ObservedAt) {
			sample.ObservedAt = disk.observedAt
		}
	}
	snapshot := s.taskRunners.Load()
	complete := snapshot != nil && taskRunnerEvidenceFresh(snapshot.metrics.CollectedAt, now)
	count := 0
	if complete {
		count = len(snapshot.active)
		sample.MemoryUsedBytes = snapshot.metrics.DeploymentMemoryBytes
	}
	// Partial samples can prove individual containers are live, but cannot
	// confirm release or extend the lifetime of missing observations.
	if snapshot != nil {
		for id, seen := range snapshot.partialLive {
			if (!complete || snapshot.active[id] == nil) && taskRunnerEvidenceFresh(seen, now) {
				count++
			}
		}
	}
	if complete || count > 0 || !s.antiHoneypotRunnerAvailable() {
		sample.SandboxCount = &count
	}
	writeJSON(w, http.StatusOK, sample)
}
