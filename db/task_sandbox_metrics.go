package db

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"strings"
	"time"
)

const (
	maxTaskSandboxMetricMillis int64   = 365 * 24 * 60 * 60 * 1000
	maxTaskSandboxCPUPercent   float64 = 100000
)

// TaskSandboxMetricInput is the classified lifecycle data collected by the
// control plane from its mTLS-protected Supervisor. It intentionally has no
// container identity, task payload, target, command or credential fields.
type TaskSandboxMetricInput struct {
	TaskID           int64
	CreatedAt        time.Time
	CreationMillis   int64
	RuntimeSeconds   int64
	CPUPercentPeak   float64
	MemoryBytesPeak  uint64
	DestroyedAt      *time.Time
	DestructionCause string
	CollectedAt      time.Time
}

// HoneypotAvoidanceEventCounts is derived from the append-only classified
// security audit, rather than trusting an execution-side counter.
type HoneypotAvoidanceEventCounts struct {
	NetworkDeniedCount  int64
	CircuitBreakerCount int64
}

func normalizeTaskSandboxMetric(input TaskSandboxMetricInput) (TaskSandboxMetricInput, error) {
	if input.TaskID <= 0 {
		return TaskSandboxMetricInput{}, fmt.Errorf("task id must be positive")
	}
	if input.CreatedAt.IsZero() {
		return TaskSandboxMetricInput{}, fmt.Errorf("sandbox created at is required")
	}
	if input.CreationMillis < 0 || input.CreationMillis > maxTaskSandboxMetricMillis {
		return TaskSandboxMetricInput{}, fmt.Errorf("sandbox creation duration is invalid")
	}
	if input.RuntimeSeconds < 0 || input.RuntimeSeconds > maxTaskSandboxMetricMillis/1000 {
		return TaskSandboxMetricInput{}, fmt.Errorf("sandbox runtime is invalid")
	}
	if input.CPUPercentPeak < 0 || input.CPUPercentPeak > maxTaskSandboxCPUPercent || math.IsNaN(input.CPUPercentPeak) || math.IsInf(input.CPUPercentPeak, 0) {
		return TaskSandboxMetricInput{}, fmt.Errorf("sandbox CPU peak is invalid")
	}
	if input.MemoryBytesPeak > math.MaxInt64 {
		return TaskSandboxMetricInput{}, fmt.Errorf("sandbox memory peak is invalid")
	}
	input.DestructionCause = strings.TrimSpace(input.DestructionCause)
	if input.DestroyedAt == nil && input.DestructionCause != "" {
		return TaskSandboxMetricInput{}, fmt.Errorf("sandbox destruction cause requires destruction time")
	}
	if input.DestroyedAt != nil && input.DestructionCause == "" {
		return TaskSandboxMetricInput{}, fmt.Errorf("sandbox destruction cause is required")
	}
	if input.DestructionCause != "" && !validTaskSandboxDestructionCause(input.DestructionCause) {
		return TaskSandboxMetricInput{}, fmt.Errorf("sandbox destruction cause is invalid")
	}
	if input.CollectedAt.IsZero() {
		input.CollectedAt = time.Now()
	}
	return input, nil
}

func validTaskSandboxDestructionCause(cause string) bool {
	switch cause {
	case "task_closed", "task_deleted", "honeypot_detected", "task_timeout", "task_completed", "task_stopped_by_user", "task_scheduled_pause", "supervisor_shutdown":
		return true
	default:
		return false
	}
}

// UpsertTaskSandboxMetrics retains high-water marks and terminal lifecycle data
// even after the disposable container disappears. Metrics are collected by the
// control plane, so the Worker never gains database access.
func (d *DB) UpsertTaskSandboxMetrics(metrics []TaskSandboxMetricInput) error {
	if d == nil || d.DB == nil {
		return fmt.Errorf("database is unavailable")
	}
	if len(metrics) == 0 {
		return nil
	}
	normalized := make([]TaskSandboxMetricInput, 0, len(metrics))
	for _, metric := range metrics {
		value, err := normalizeTaskSandboxMetric(metric)
		if err != nil {
			return err
		}
		normalized = append(normalized, value)
	}
	tx, err := d.Begin()
	if err != nil {
		return fmt.Errorf("begin sandbox metrics: %w", err)
	}
	defer tx.Rollback()
	for _, metric := range normalized {
		_, err := tx.Exec(`
			INSERT INTO task_sandbox_metrics(
				task_id, sandbox_created_at, creation_millis, runtime_seconds,
				cpu_percent_peak, memory_bytes_peak, destroyed_at, destruction_cause,
				last_collected_at
			)
			SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9
			WHERE EXISTS (SELECT 1 FROM tasks WHERE id=$1)
			ON CONFLICT (task_id) DO UPDATE SET
				sandbox_created_at=EXCLUDED.sandbox_created_at,
				creation_millis=CASE WHEN EXCLUDED.sandbox_created_at > task_sandbox_metrics.sandbox_created_at
					THEN EXCLUDED.creation_millis ELSE task_sandbox_metrics.creation_millis END,
				runtime_seconds=CASE WHEN EXCLUDED.sandbox_created_at > task_sandbox_metrics.sandbox_created_at
					THEN EXCLUDED.runtime_seconds ELSE GREATEST(task_sandbox_metrics.runtime_seconds, EXCLUDED.runtime_seconds) END,
				cpu_percent_peak=CASE WHEN EXCLUDED.sandbox_created_at > task_sandbox_metrics.sandbox_created_at
					THEN EXCLUDED.cpu_percent_peak ELSE GREATEST(task_sandbox_metrics.cpu_percent_peak, EXCLUDED.cpu_percent_peak) END,
				memory_bytes_peak=CASE WHEN EXCLUDED.sandbox_created_at > task_sandbox_metrics.sandbox_created_at
					THEN EXCLUDED.memory_bytes_peak ELSE GREATEST(task_sandbox_metrics.memory_bytes_peak, EXCLUDED.memory_bytes_peak) END,
				destroyed_at=CASE WHEN EXCLUDED.sandbox_created_at > task_sandbox_metrics.sandbox_created_at
					THEN EXCLUDED.destroyed_at ELSE COALESCE(task_sandbox_metrics.destroyed_at, EXCLUDED.destroyed_at) END,
				destruction_cause=CASE
					WHEN EXCLUDED.sandbox_created_at > task_sandbox_metrics.sandbox_created_at THEN EXCLUDED.destruction_cause
					WHEN task_sandbox_metrics.destroyed_at IS NULL THEN EXCLUDED.destruction_cause
					ELSE task_sandbox_metrics.destruction_cause
				END,
				last_collected_at=CASE WHEN EXCLUDED.sandbox_created_at > task_sandbox_metrics.sandbox_created_at
					THEN EXCLUDED.last_collected_at ELSE GREATEST(task_sandbox_metrics.last_collected_at, EXCLUDED.last_collected_at) END
			WHERE EXCLUDED.sandbox_created_at >= task_sandbox_metrics.sandbox_created_at`,
			metric.TaskID, metric.CreatedAt, metric.CreationMillis, metric.RuntimeSeconds,
			metric.CPUPercentPeak, int64(metric.MemoryBytesPeak), metric.DestroyedAt,
			metric.DestructionCause, metric.CollectedAt)
		if err != nil {
			return fmt.Errorf("upsert sandbox metric for task %d: %w", metric.TaskID, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit sandbox metrics: %w", err)
	}
	return nil
}

const runnerReleasedSQL = `CASE
			WHEN state.task_id IS NULL THEN COALESCE(metric.destroyed_at IS NOT NULL, FALSE)
			WHEN metric.task_id IS NULL THEN state.runner_released
			WHEN state.updated_at >= COALESCE(metric.destroyed_at, metric.sandbox_created_at) THEN state.runner_released
			ELSE metric.destroyed_at IS NOT NULL
		END`

// TaskSandboxRunnerReleases returns only tasks with durable Runner evidence.
// A missing key differs from a failed release even after a configuration change.
// A zero taskID loads one snapshot for the list or the recovery loop.
func (d *DB) TaskSandboxRunnerReleases(ctx context.Context, taskID int64) (map[int64]bool, error) {
	if d == nil || d.DB == nil {
		return nil, fmt.Errorf("database is unavailable")
	}
	rows, err := d.QueryContext(ctx, `SELECT t.id,`+runnerReleasedSQL+`
FROM tasks t LEFT JOIN task_sandbox_runner_state state ON state.task_id=t.id
LEFT JOIN task_sandbox_metrics metric ON metric.task_id=t.id
WHERE (t.id=$1 OR ($1=0 AND t.deleted_at IS NULL AND t.archived_at IS NULL))
AND (state.task_id IS NOT NULL OR metric.task_id IS NOT NULL)`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]bool{}
	for rows.Next() {
		var id int64
		var released bool
		if err := rows.Scan(&id, &released); err != nil {
			return nil, err
		}
		out[id] = released
	}
	return out, rows.Err()
}

// TaskSandboxRunnerReleased reads durable state because the Supervisor keeps live Runner state in memory.
func (d *DB) TaskSandboxRunnerReleased(taskID int64) (bool, error) {
	if d == nil || d.DB == nil {
		return false, fmt.Errorf("database is unavailable")
	}
	if taskID <= 0 {
		return false, fmt.Errorf("task id must be positive")
	}
	states, err := d.TaskSandboxRunnerReleases(context.Background(), taskID)
	if err != nil {
		return false, fmt.Errorf("query task sandbox lifecycle: %w", err)
	}
	return states[taskID], nil
}

// SetTaskSandboxRunnerReleased persists operator controls because Runner state is lost when Supervisor restarts.
func (d *DB) SetTaskSandboxRunnerReleased(taskID int64, released bool) error {
	return d.SetTaskSandboxRunnerReleasedContext(context.Background(), taskID, released)
}

func (d *DB) SetTaskSandboxRunnerReleasedContext(ctx context.Context, taskID int64, released bool) error {
	if d == nil || d.DB == nil {
		return fmt.Errorf("database is unavailable")
	}
	if taskID <= 0 {
		return fmt.Errorf("task id must be positive")
	}
	_, err := d.ExecContext(ctx, `
		INSERT INTO task_sandbox_runner_state(task_id, runner_released, updated_at)
		SELECT $1, $2, now() WHERE EXISTS (SELECT 1 FROM tasks WHERE id=$1)
		ON CONFLICT (task_id) DO UPDATE SET runner_released=EXCLUDED.runner_released, updated_at=EXCLUDED.updated_at`,
		taskID, released)
	if err != nil {
		return fmt.Errorf("persist task sandbox lifecycle: %w", err)
	}
	return nil
}

// SandboxQueueStats reads the queue aggregates without loading task details or related records.
func (d *DB) SandboxQueueStats() (int64, time.Time, error) {
	var count int64
	var oldest sql.NullTime
	err := d.QueryRow(`SELECT COUNT(*), MIN(queued_at)
		FROM tasks WHERE deleted_at IS NULL AND queued AND anti_honeypot_enabled`).Scan(&count, &oldest)
	if err != nil {
		return 0, time.Time{}, fmt.Errorf("query sandbox queue stats: %w", err)
	}
	return count, oldest.Time, nil
}

// HoneypotAvoidanceEventCounts returns only fixed event categories from the
// task audit trail. It cannot disclose target or Worker execution contents.
func (d *DB) HoneypotAvoidanceEventCounts() (HoneypotAvoidanceEventCounts, error) {
	if d == nil || d.DB == nil {
		return HoneypotAvoidanceEventCounts{}, fmt.Errorf("database is unavailable")
	}
	var counts HoneypotAvoidanceEventCounts
	err := d.QueryRow(`
		SELECT
			COUNT(*) FILTER (WHERE event_type='sandbox_egress_denied'),
			COUNT(*) FILTER (WHERE severity='critical')
		FROM task_security_events`).Scan(&counts.NetworkDeniedCount, &counts.CircuitBreakerCount)
	if err != nil {
		return HoneypotAvoidanceEventCounts{}, fmt.Errorf("query honeypot avoidance event counts: %w", err)
	}
	return counts, nil
}
