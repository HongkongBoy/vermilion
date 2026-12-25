package db

import (
	"context"
	"database/sql"
	"errors"
)

// BeginTaskStop persists the execution hold and fences durable background work
// together, so a restart cannot resume work while cleanup is incomplete.
func (d *DB) BeginTaskStop(ctx context.Context, id int64) (bool, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var taskID int64
	err = tx.QueryRowContext(ctx, `UPDATE tasks
		SET status='stopping', paused=true, queued=false, queued_at=NULL, queue_mode=''
		WHERE id=$1 AND deleted_at IS NULL AND status IN ('created','running','paused','stopping','stopped')
		RETURNING id`, id).Scan(&taskID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE finding_report_recoveries
		SET state='failed', last_error='任务已停止' WHERE task_id=$1 AND state IN ('pending','running')`, taskID); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE agent_trigger_dispatches
		SET state='cancelled', last_error='任务已停止' WHERE task_id=$1 AND state IN ('pending','sending')`, taskID); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

func (d *DB) FinishTaskStop(ctx context.Context, id int64) (bool, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var explorationID int64
	err = tx.QueryRowContext(ctx, `UPDATE tasks SET status='stopped', paused=false,
		completed_at=COALESCE(completed_at, now()) WHERE id=$1 AND deleted_at IS NULL AND status='stopping'
		RETURNING exploration_id`, id).Scan(&explorationID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE exploration_nodes
		SET state='stopped', blocked_reason='task_stopped_by_user', completed_at=COALESCE(completed_at, now())
		WHERE exploration_id=$1 AND kind='intent' AND state IN ('open','running','paused')`, explorationID); err != nil {
		return false, err
	}
	return true, tx.Commit()
}
