package runner

import (
	"fmt"
	"strings"
	"time"
)

const (
	TaskDestructionCauseClosed             = "task_closed"
	TaskDestructionCauseDeleted            = "task_deleted"
	TaskDestructionCauseHoneypotDetected   = "honeypot_detected"
	TaskDestructionCauseTimeout            = "task_timeout"
	TaskDestructionCauseCompleted          = "task_completed"
	TaskDestructionCauseStoppedByUser      = "task_stopped_by_user"
	TaskDestructionCauseScheduledPause     = "task_scheduled_pause"
	TaskDestructionCauseSupervisorShutdown = "supervisor_shutdown"
)

// NormalizeTaskDestructionCause restricts lifecycle audit data to fixed labels.
// The caller never gets to turn the Supervisor metric channel into free-form logs.
func NormalizeTaskDestructionCause(cause string) (string, error) {
	cause = strings.TrimSpace(cause)
	if cause == "" {
		return TaskDestructionCauseClosed, nil
	}
	switch cause {
	case TaskDestructionCauseClosed,
		TaskDestructionCauseDeleted,
		TaskDestructionCauseHoneypotDetected,
		TaskDestructionCauseTimeout,
		TaskDestructionCauseCompleted,
		TaskDestructionCauseStoppedByUser,
		TaskDestructionCauseScheduledPause,
		TaskDestructionCauseSupervisorShutdown:
		return cause, nil
	default:
		return "", fmt.Errorf("invalid task destruction cause")
	}
}

// SandboxMetrics contains operational data for disposable task Runners. It
// deliberately excludes command text, target data, capabilities and container
// identifiers so it is safe for the protected Supervisor channel.
type SandboxMetrics struct {
	CollectedAt           time.Time           `json:"collected_at"`
	ActiveRunners         int                 `json:"active_runners"`
	Tasks                 []SandboxTaskMetric `json:"tasks"`
	DeploymentMemoryBytes *uint64             `json:"deployment_memory_bytes,omitempty"`
}

// SandboxTaskMetric is one task Runner lifecycle snapshot. CPU and memory are
// best-effort peaks sampled by the Supervisor while the container is alive.
type SandboxTaskMetric struct {
	TaskID           int64      `json:"task_id"`
	CreatedAt        time.Time  `json:"created_at"`
	CreationMillis   int64      `json:"creation_millis"`
	RuntimeSeconds   int64      `json:"runtime_seconds"`
	CPUPercentPeak   float64    `json:"cpu_percent_peak"`
	MemoryBytesPeak  uint64     `json:"memory_bytes_peak"`
	Paused           bool       `json:"paused,omitempty"`
	PauseUnconfirmed bool       `json:"pause_unconfirmed,omitempty"`
	DestroyedAt      *time.Time `json:"destroyed_at,omitempty"`
	DestructionCause string     `json:"destruction_cause,omitempty"`
}
