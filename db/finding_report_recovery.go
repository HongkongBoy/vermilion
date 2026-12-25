package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

const FindingReportRecoveryMaxAttempts = 5

const (
	findingReportRecoveryPending  = "pending"
	findingReportRecoveryRunning  = "running"
	findingReportRecoveryComplete = "complete"
	findingReportRecoveryFailed   = "failed"
)

// FindingReportRecovery is one durable attempt to finish the two reports for a
// recorded finding. Attempts are scoped to an evidence version so changed evidence
// gets a fresh recovery budget instead of inheriting an old terminal failure.
type FindingReportRecovery struct {
	FindingID       int64
	TaskID          int64
	NodeID          int64
	EvidenceVersion int64
	TaskDescription string
	TaskGoal        string
	State           string
	Attempts        int
	NextAttemptAt   time.Time
}

// FindingReportRecoveryOutcome records the state after a reporter conversation
// ends. Ignored means a newer worker already owns the recovery lease.
type FindingReportRecoveryOutcome struct {
	State         string
	NextAttemptAt time.Time
	Ignored       bool
}

// EnqueueIncompleteFindingReportRecoveries records only paused scheduled tasks that
// were sent to the reporter before but have either report form missing or stale.
// Ordinary tasks are deliberately excluded: an operator must explicitly request
// report work.
func (d *DB) EnqueueIncompleteFindingReportRecoveries(ctx context.Context) (int64, error) {
	return d.enqueueIncompleteFindingReportRecoveries(ctx, 0, true, false)
}

// EnqueueTaskIncompleteFindingReportRecoveries records report work for one task
// after an explicit operator request. Callers must enforce the task-state policy
// before invoking it; keeping that policy out of the DB lets scheduled and manual
// paths share exactly the same evidence and idempotency rules.
func (d *DB) EnqueueTaskIncompleteFindingReportRecoveries(ctx context.Context, taskID int64) (int64, error) {
	if taskID <= 0 {
		return 0, fmt.Errorf("task id must be positive")
	}
	return d.enqueueIncompleteFindingReportRecoveries(ctx, taskID, false, false)
}

// RestartTaskIncompleteFindingReportRecoveries begins a new operator-requested
// recovery cycle for one paused task. It resets a terminal automatic-retry budget,
// but never disturbs a Reporter conversation that still owns a live lease.
func (d *DB) RestartTaskIncompleteFindingReportRecoveries(ctx context.Context, taskID int64) (int64, error) {
	if taskID <= 0 {
		return 0, fmt.Errorf("task id must be positive")
	}
	return d.enqueueIncompleteFindingReportRecoveries(ctx, taskID, false, true)
}

// EnqueueScheduledTaskIncompleteFindingReportRecoveries starts automatic recovery
// for one task paused by its run-window policy. It keeps ordinary paused tasks out
// of the automatic path.
func (d *DB) EnqueueScheduledTaskIncompleteFindingReportRecoveries(ctx context.Context, taskID int64) (int64, error) {
	if taskID <= 0 {
		return 0, fmt.Errorf("task id must be positive")
	}
	return d.enqueueIncompleteFindingReportRecoveries(ctx, taskID, true, false)
}

func (d *DB) HasFindingReportRecoveries(ctx context.Context, taskID int64) (bool, error) {
	if taskID < 0 {
		return false, fmt.Errorf("task id must not be negative")
	}
	var found bool
	err := d.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM finding_report_recoveries
		WHERE state IN ('pending','running') AND ($1::bigint=0 OR task_id=$1)
	)`, taskID).Scan(&found)
	return found, err
}

func (d *DB) enqueueIncompleteFindingReportRecoveries(ctx context.Context, taskID int64, scheduledOnly, restart bool) (int64, error) {
	result, err := d.ExecContext(ctx, `
INSERT INTO finding_report_recoveries(finding_id,task_id,node_id,evidence_version)
SELECT f.id,f.task_id,f.node_id,f.evidence_version
FROM findings f
JOIN tasks t ON t.id=f.task_id AND t.deleted_at IS NULL AND t.status NOT IN ('stopping','stopped')
LEFT JOIN finding_delivery_reports r ON r.task_id=f.task_id AND r.finding_id=f.id
WHERE f.node_id IS NOT NULL
	  AND ($1::bigint = 0 OR t.id = $1)
	  AND t.paused=true
	  AND ($2::boolean = false OR t.run_window IS NOT NULL)
		  AND `+findingTargetHoneypotNotSuppressedSQL+`
	  AND (
	      NULLIF(btrim(COALESCE(f.report,'')), '') IS NULL
	      OR f.report_evidence_version IS DISTINCT FROM f.evidence_version
	      OR NULLIF(btrim(COALESCE(r.content,'')), '') IS NULL
	      OR r.evidence_version IS DISTINCT FROM f.evidence_version
	  )
  AND EXISTS (
      SELECT 1
      FROM conversations c
      JOIN conversation_activities ca ON ca.conversation_id=c.id
      WHERE c.agent_key='reporter' AND ca.kind='user'
        AND position(('finding recorded: ' || f.node_id::text || E'\n') in COALESCE(ca.detail,'')) > 0
  )
ON CONFLICT (finding_id) DO UPDATE SET
    task_id=EXCLUDED.task_id,
    node_id=EXCLUDED.node_id,
    evidence_version=EXCLUDED.evidence_version,
    state=CASE
        WHEN $3::boolean AND (finding_report_recoveries.state<>'running' OR finding_report_recoveries.next_attempt_at<=now()) THEN 'pending'
        WHEN finding_report_recoveries.evidence_version IS DISTINCT FROM EXCLUDED.evidence_version
          OR finding_report_recoveries.state='complete' THEN 'pending'
        ELSE finding_report_recoveries.state
    END,
    attempts=CASE
        WHEN $3::boolean AND (finding_report_recoveries.state<>'running' OR finding_report_recoveries.next_attempt_at<=now()) THEN 0
        WHEN finding_report_recoveries.evidence_version IS DISTINCT FROM EXCLUDED.evidence_version
          OR finding_report_recoveries.state='complete' THEN 0
        ELSE finding_report_recoveries.attempts
    END,
    next_attempt_at=CASE
        WHEN $3::boolean AND (finding_report_recoveries.state<>'running' OR finding_report_recoveries.next_attempt_at<=now()) THEN now()
        WHEN finding_report_recoveries.evidence_version IS DISTINCT FROM EXCLUDED.evidence_version
          OR finding_report_recoveries.state='complete' THEN now()
        ELSE finding_report_recoveries.next_attempt_at
    END,
    last_error=CASE
        WHEN $3::boolean AND (finding_report_recoveries.state<>'running' OR finding_report_recoveries.next_attempt_at<=now()) THEN '操作员手动重启报告撰写'
        WHEN finding_report_recoveries.evidence_version IS DISTINCT FROM EXCLUDED.evidence_version
          OR finding_report_recoveries.state='complete' THEN ''
        ELSE finding_report_recoveries.last_error
    END
WHERE finding_report_recoveries.task_id IS DISTINCT FROM EXCLUDED.task_id
   OR finding_report_recoveries.node_id IS DISTINCT FROM EXCLUDED.node_id
   OR finding_report_recoveries.evidence_version IS DISTINCT FROM EXCLUDED.evidence_version
   OR finding_report_recoveries.state='complete'
   OR ($3::boolean AND (finding_report_recoveries.state<>'running' OR finding_report_recoveries.next_attempt_at<=now()))`, taskID, scheduledOnly, restart)
	if err != nil {
		return 0, fmt.Errorf("enqueue incomplete finding report recoveries: %w", err)
	}
	return result.RowsAffected()
}

// ClaimFindingReportRecoveries leases due recoveries. A process can die after a
// claim; the lease then makes the same finding eligible again without creating a
// second recovery record or conversation flood.
func (d *DB) ClaimFindingReportRecoveries(ctx context.Context, limit int, lease time.Duration) ([]*FindingReportRecovery, error) {
	return d.claimFindingReportRecoveries(ctx, 0, true, limit, lease)
}

// ClaimTaskFindingReportRecoveries claims work for a single task that an operator
// explicitly selected. It cannot consume a scheduled task's automatic recovery.
func (d *DB) ClaimTaskFindingReportRecoveries(ctx context.Context, taskID int64, limit int, lease time.Duration) ([]*FindingReportRecovery, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("task id must be positive")
	}
	return d.claimFindingReportRecoveries(ctx, taskID, false, limit, lease)
}

func (d *DB) claimFindingReportRecoveries(ctx context.Context, taskID int64, scheduledOnly bool, limit int, lease time.Duration) ([]*FindingReportRecovery, error) {
	if limit <= 0 {
		return nil, nil
	}
	if lease <= 0 {
		return nil, errors.New("finding report recovery lease must be positive")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // commit makes rollback a no-op

	if _, err := tx.ExecContext(ctx, `
	UPDATE finding_report_recoveries recovery
		SET state='complete',next_attempt_at=now(),last_error='目标端点存在未解除的蜜罐风险，不生成报告'
	FROM findings f
	JOIN tasks t ON t.id=f.task_id AND t.deleted_at IS NULL AND t.status NOT IN ('stopping','stopped')
	WHERE recovery.finding_id=f.id
	  AND recovery.task_id=f.task_id
	  AND ($1::bigint = 0 OR recovery.task_id=$1)
	  AND t.paused=true
	  AND ($2::boolean = false OR t.run_window IS NOT NULL)
		  AND `+findingTargetHoneypotSuppressedSQL+`
	  AND recovery.state<>'complete'`, taskID, scheduledOnly); err != nil {
		return nil, fmt.Errorf("complete suppressed target reports: %w", err)
	}

	if _, err := tx.ExecContext(ctx, `
UPDATE finding_report_recoveries recovery
SET state='complete',next_attempt_at=now(),last_error=''
FROM findings f
	JOIN tasks t ON t.id=f.task_id AND t.deleted_at IS NULL AND t.status NOT IN ('stopping','stopped')
LEFT JOIN finding_delivery_reports r ON r.task_id=f.task_id AND r.finding_id=f.id
WHERE recovery.finding_id=f.id
	  AND recovery.task_id=f.task_id
	  AND ($1::bigint = 0 OR recovery.task_id=$1)
	  AND t.paused=true
	  AND ($2::boolean = false OR t.run_window IS NOT NULL)
  AND NULLIF(btrim(COALESCE(f.report,'')), '') IS NOT NULL
  AND f.report_evidence_version=f.evidence_version
  AND NULLIF(btrim(COALESCE(r.content,'')), '') IS NOT NULL
	  AND r.evidence_version=f.evidence_version
	  AND recovery.state<>'complete'`, taskID, scheduledOnly); err != nil {
		return nil, fmt.Errorf("complete recovered reports: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
UPDATE finding_report_recoveries recovery
SET state='failed',next_attempt_at=now(),last_error='自动恢复已达到重试上限'
WHERE recovery.state IN ('pending','running')
  AND recovery.attempts >= $1
  AND recovery.next_attempt_at <= now()
  AND EXISTS (
      SELECT 1 FROM tasks t
      WHERE t.id=recovery.task_id AND t.deleted_at IS NULL AND t.status NOT IN ('stopping','stopped')
        AND ($2::bigint = 0 OR t.id=$2)
		AND t.paused=true
        AND ($3::boolean = false OR t.run_window IS NOT NULL)
  )`, FindingReportRecoveryMaxAttempts, taskID, scheduledOnly); err != nil {
		return nil, fmt.Errorf("stop exhausted finding report recoveries: %w", err)
	}

	rows, err := tx.QueryContext(ctx, `
SELECT recovery.finding_id
FROM finding_report_recoveries recovery
	JOIN findings f ON f.id=recovery.finding_id AND f.task_id=recovery.task_id
JOIN tasks t ON t.id=recovery.task_id AND t.deleted_at IS NULL AND t.status NOT IN ('stopping','stopped')
WHERE recovery.state IN ('pending','running')
  AND recovery.attempts < $1
  AND recovery.next_attempt_at <= now()
	  AND ($2::bigint = 0 OR t.id=$2)
		  AND t.paused=true
	  AND ($3::boolean = false OR t.run_window IS NOT NULL)
		  AND `+findingTargetHoneypotNotSuppressedSQL+`
ORDER BY recovery.next_attempt_at,recovery.finding_id
FOR UPDATE SKIP LOCKED
LIMIT $4`, FindingReportRecoveryMaxAttempts, taskID, scheduledOnly, limit)
	if err != nil {
		return nil, fmt.Errorf("select due finding report recoveries: %w", err)
	}
	ids := make([]int64, 0, limit)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return nil, tx.Commit()
	}

	marks, args := placeholders(2, ids)
	if _, err := tx.ExecContext(ctx, `
UPDATE finding_report_recoveries
SET state='running',attempts=attempts+1,next_attempt_at=now()+make_interval(secs => $1),last_error=''
WHERE finding_id IN (`+marks+`)`, append([]any{lease.Seconds()}, args...)...); err != nil {
		return nil, fmt.Errorf("lease finding report recoveries: %w", err)
	}
	loadMarks, loadArgs := placeholders(1, ids)
	rows, err = tx.QueryContext(ctx, `
SELECT recovery.finding_id,recovery.task_id,recovery.node_id,recovery.evidence_version,
       t.description,t.goal,recovery.state,recovery.attempts,recovery.next_attempt_at
FROM finding_report_recoveries recovery
JOIN tasks t ON t.id=recovery.task_id AND t.deleted_at IS NULL AND t.status NOT IN ('stopping','stopped')
WHERE recovery.finding_id IN (`+loadMarks+`)
ORDER BY recovery.finding_id`, loadArgs...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*FindingReportRecovery, 0, len(ids))
	for rows.Next() {
		recovery := &FindingReportRecovery{}
		if err := rows.Scan(&recovery.FindingID, &recovery.TaskID, &recovery.NodeID, &recovery.EvidenceVersion,
			&recovery.TaskDescription, &recovery.TaskGoal, &recovery.State, &recovery.Attempts, &recovery.NextAttemptAt); err != nil {
			return nil, err
		}
		out = append(out, recovery)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

// FinishFindingReportRecovery checks the persisted reports after one reporter
// conversation. A stale process cannot overwrite the outcome of a later lease.
func (d *DB) FinishFindingReportRecovery(ctx context.Context, recovery FindingReportRecovery) (FindingReportRecoveryOutcome, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return FindingReportRecoveryOutcome{}, err
	}
	defer tx.Rollback() //nolint:errcheck // commit makes rollback a no-op

	var (
		state           string
		attempts        int
		jobEvidence     int64
		currentEvidence int64
		detailed        bool
		delivery        bool
	)
	err = tx.QueryRowContext(ctx, `
SELECT recovery.state,recovery.attempts,recovery.evidence_version,f.evidence_version,
       NULLIF(btrim(COALESCE(f.report,'')), '') IS NOT NULL AND f.report_evidence_version=f.evidence_version,
       NULLIF(btrim(COALESCE(r.content,'')), '') IS NOT NULL AND r.evidence_version=f.evidence_version
FROM finding_report_recoveries recovery
JOIN findings f ON f.id=recovery.finding_id
LEFT JOIN finding_delivery_reports r ON r.task_id=f.task_id AND r.finding_id=f.id
WHERE recovery.finding_id=$1
	FOR UPDATE OF recovery`, recovery.FindingID).Scan(&state, &attempts, &jobEvidence, &currentEvidence, &detailed, &delivery)
	if errors.Is(err, sql.ErrNoRows) {
		return FindingReportRecoveryOutcome{Ignored: true}, tx.Commit()
	}
	if err != nil {
		return FindingReportRecoveryOutcome{}, err
	}
	if state != findingReportRecoveryRunning || attempts != recovery.Attempts || jobEvidence != recovery.EvidenceVersion {
		return FindingReportRecoveryOutcome{State: state, Ignored: true}, tx.Commit()
	}
	suppressed, err := findingTargetHoneypotSuppressed(tx, recovery.FindingID)
	if err != nil {
		return FindingReportRecoveryOutcome{}, err
	}
	if suppressed {
		if _, err := tx.ExecContext(ctx, `UPDATE finding_report_recoveries
				SET state='complete',next_attempt_at=now(),last_error='目标端点存在未解除的蜜罐风险，不生成报告' WHERE finding_id=$1`, recovery.FindingID); err != nil {
			return FindingReportRecoveryOutcome{}, err
		}
		if err := tx.Commit(); err != nil {
			return FindingReportRecoveryOutcome{}, err
		}
		return FindingReportRecoveryOutcome{State: findingReportRecoveryComplete}, nil
	}

	if detailed && delivery {
		if _, err := tx.ExecContext(ctx, `UPDATE finding_report_recoveries
SET state='complete',next_attempt_at=now(),last_error='' WHERE finding_id=$1`, recovery.FindingID); err != nil {
			return FindingReportRecoveryOutcome{}, err
		}
		if err := tx.Commit(); err != nil {
			return FindingReportRecoveryOutcome{}, err
		}
		return FindingReportRecoveryOutcome{State: findingReportRecoveryComplete}, nil
	}

	if currentEvidence != jobEvidence {
		if _, err := tx.ExecContext(ctx, `UPDATE finding_report_recoveries
SET evidence_version=$2,state='pending',attempts=0,next_attempt_at=now(),last_error='报告生成期间证据发生变化，已按新版本重新排队'
WHERE finding_id=$1`, recovery.FindingID, currentEvidence); err != nil {
			return FindingReportRecoveryOutcome{}, err
		}
		if err := tx.Commit(); err != nil {
			return FindingReportRecoveryOutcome{}, err
		}
		return FindingReportRecoveryOutcome{State: findingReportRecoveryPending}, nil
	}

	if attempts >= FindingReportRecoveryMaxAttempts {
		if _, err := tx.ExecContext(ctx, `UPDATE finding_report_recoveries
SET state='failed',next_attempt_at=now(),last_error='报告会话结束后两份报告仍未完整写入，已达到自动恢复重试上限'
WHERE finding_id=$1`, recovery.FindingID); err != nil {
			return FindingReportRecoveryOutcome{}, err
		}
		if err := tx.Commit(); err != nil {
			return FindingReportRecoveryOutcome{}, err
		}
		return FindingReportRecoveryOutcome{State: findingReportRecoveryFailed}, nil
	}

	next := time.Now().Add(findingReportRecoveryBackoff(attempts))
	if _, err := tx.ExecContext(ctx, `UPDATE finding_report_recoveries
SET state='pending',next_attempt_at=$2,last_error='报告会话结束后两份报告仍未完整写入，将按退避策略重试'
WHERE finding_id=$1`, recovery.FindingID, next); err != nil {
		return FindingReportRecoveryOutcome{}, err
	}
	if err := tx.Commit(); err != nil {
		return FindingReportRecoveryOutcome{}, err
	}
	return FindingReportRecoveryOutcome{State: findingReportRecoveryPending, NextAttemptAt: next}, nil
}

func findingReportRecoveryBackoff(attempt int) time.Duration {
	switch attempt {
	case 1:
		return 2 * time.Minute
	case 2:
		return 5 * time.Minute
	case 3:
		return 15 * time.Minute
	case 4:
		return 30 * time.Minute
	default:
		return time.Hour
	}
}
