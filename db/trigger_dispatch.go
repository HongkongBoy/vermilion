package db

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

const triggerDispatchCols = `id, trigger_id, dedupe_key, agent_key, title, message, task_id, mergeable,
	task_desc, task_goal, state, attempts, next_attempt_at, last_error, conversation_id, created_at, delivered_at`

// TriggerDispatch is a durable trigger fire. Its payload is snapshotted so a
// later trigger edit cannot change work that had already become due.
type TriggerDispatch struct {
	ID             int64
	TriggerID      int64
	DedupeKey      string
	AgentKey       string
	Title          string
	Message        string
	TaskID         int64
	Mergeable      bool
	TaskDesc       string
	TaskGoal       string
	State          string
	Attempts       int
	NextAttemptAt  time.Time
	LastError      string
	ConversationID *int64
	CreatedAt      time.Time
	DeliveredAt    *time.Time
}

func scanTriggerDispatch(row interface{ Scan(...any) error }) (*TriggerDispatch, error) {
	var dispatch TriggerDispatch
	var conversationID sql.NullInt64
	var deliveredAt sql.NullTime
	err := row.Scan(
		&dispatch.ID, &dispatch.TriggerID, &dispatch.DedupeKey, &dispatch.AgentKey,
		&dispatch.Title, &dispatch.Message, &dispatch.TaskID, &dispatch.Mergeable,
		&dispatch.TaskDesc, &dispatch.TaskGoal, &dispatch.State, &dispatch.Attempts,
		&dispatch.NextAttemptAt, &dispatch.LastError, &conversationID, &dispatch.CreatedAt, &deliveredAt,
	)
	if conversationID.Valid {
		dispatch.ConversationID = &conversationID.Int64
	}
	if deliveredAt.Valid {
		dispatch.DeliveredAt = &deliveredAt.Time
	}
	return &dispatch, err
}

// PersistTriggerDispatches writes newly observed fires and their scheduler
// watermarks in one transaction. Advancing a watermark without its matching
// durable dispatch would otherwise lose an event across a process restart.
func (d *DB) PersistTriggerDispatches(ctx context.Context, dispatches []TriggerDispatch, state map[string]string, touchTriggerIDs []int64) (int, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck // commit makes rollback a no-op

	inserted := 0
	for _, dispatch := range dispatches {
		if dispatch.TriggerID <= 0 || strings.TrimSpace(dispatch.DedupeKey) == "" || strings.TrimSpace(dispatch.AgentKey) == "" {
			return 0, fmt.Errorf("invalid trigger dispatch")
		}
		var id int64
		err := tx.QueryRowContext(ctx, `INSERT INTO agent_trigger_dispatches(
	trigger_id,dedupe_key,agent_key,title,message,task_id,mergeable,task_desc,task_goal)
SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9
WHERE NOT EXISTS (SELECT 1 FROM tasks WHERE id=$6 AND status IN ('stopping','stopped'))
ON CONFLICT(trigger_id,dedupe_key) DO NOTHING
RETURNING id`, dispatch.TriggerID, dispatch.DedupeKey, dispatch.AgentKey, dispatch.Title,
			dispatch.Message, dispatch.TaskID, dispatch.Mergeable, dispatch.TaskDesc, dispatch.TaskGoal).Scan(&id)
		if err == nil {
			inserted++
			continue
		}
		if err != sql.ErrNoRows {
			return 0, fmt.Errorf("insert trigger dispatch: %w", err)
		}
	}
	for key, value := range state {
		if strings.TrimSpace(key) == "" {
			return 0, fmt.Errorf("scheduler state key is empty")
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO scheduler_state(key,value) VALUES ($1,$2)
ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value`, key, value); err != nil {
			return 0, fmt.Errorf("persist scheduler state %q: %w", key, err)
		}
	}
	for _, id := range touchTriggerIDs {
		if id <= 0 {
			return 0, fmt.Errorf("invalid trigger id")
		}
		if _, err := tx.ExecContext(ctx, `UPDATE agent_triggers SET last_fire=now() WHERE id=$1`, id); err != nil {
			return 0, fmt.Errorf("touch trigger %d: %w", id, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return inserted, nil
}

// ClaimTriggerDispatches leases due fires. A crashed dispatcher leaves rows in
// sending until the lease expires, at which point another process can continue.
func (d *DB) ClaimTriggerDispatches(ctx context.Context, limit int, lease time.Duration) ([]*TriggerDispatch, error) {
	return d.claimTriggerDispatches(ctx, limit, lease, nil)
}

func (d *DB) PendingTriggerDispatchAgentKeys(ctx context.Context) ([]string, error) {
	rows, err := d.QueryContext(ctx, `SELECT DISTINCT agent_key FROM agent_trigger_dispatches
	WHERE state IN ('pending','sending') AND next_attempt_at<=now() ORDER BY agent_key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var keys []string
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, rows.Err()
}

func (d *DB) ClaimTriggerDispatchesForAgents(ctx context.Context, limit int, lease time.Duration, agentKeys []string) ([]*TriggerDispatch, error) {
	keys := make([]string, 0, len(agentKeys))
	seen := make(map[string]struct{}, len(agentKeys))
	for _, key := range agentKeys {
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		keys = append(keys, key)
	}
	if len(keys) == 0 {
		return nil, nil
	}
	return d.claimTriggerDispatches(ctx, limit, lease, keys)
}

func (d *DB) claimTriggerDispatches(ctx context.Context, limit int, lease time.Duration, agentKeys []string) ([]*TriggerDispatch, error) {
	if limit <= 0 {
		return nil, nil
	}
	if lease <= 0 {
		return nil, fmt.Errorf("trigger dispatch lease must be positive")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // commit makes rollback a no-op

	query := `SELECT id FROM agent_trigger_dispatches dispatch
WHERE state IN ('pending','sending') AND next_attempt_at<=now()
AND NOT EXISTS (SELECT 1 FROM tasks WHERE id=dispatch.task_id AND status IN ('stopping','stopped'))`
	args := make([]any, 0, 2)
	limitArg := 1
	if len(agentKeys) > 0 {
		query += ` AND agent_key=ANY($1::text[])`
		args = append(args, agentKeys)
		limitArg = 2
	}
	query += fmt.Sprintf(` ORDER BY next_attempt_at,id FOR UPDATE SKIP LOCKED LIMIT $%d`, limitArg)
	args = append(args, limit)
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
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
	if _, err := tx.ExecContext(ctx, `UPDATE agent_trigger_dispatches
SET state='sending',attempts=attempts+1,next_attempt_at=now()+make_interval(secs => $1),last_error=''
WHERE id IN (`+marks+`)`, append([]any{lease.Seconds()}, args...)...); err != nil {
		return nil, err
	}
	loadMarks, loadArgs := placeholders(1, ids)
	rows, err = tx.QueryContext(ctx, `SELECT `+triggerDispatchCols+` FROM agent_trigger_dispatches
	WHERE id IN (`+loadMarks+`) ORDER BY id`, loadArgs...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	dispatches := make([]*TriggerDispatch, 0, len(ids))
	for rows.Next() {
		dispatch, err := scanTriggerDispatch(rows)
		if err != nil {
			return nil, err
		}
		dispatches = append(dispatches, dispatch)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return dispatches, nil
}

// ReleaseTriggerDispatches makes a claim immediately available again when the
// local queue cannot accept it. It is intentionally explicit instead of waiting
// for the lease, so a temporary missing chat runner does not hide ready work.
func (d *DB) ReleaseTriggerDispatches(ctx context.Context, ids []int64, cause error) error {
	if len(ids) == 0 {
		return nil
	}
	message := "trigger queue unavailable"
	if cause != nil {
		message = cause.Error()
	}
	message = strings.TrimSpace(message)
	if len([]rune(message)) > 1000 {
		message = string([]rune(message)[:1000])
	}
	marks, args := placeholders(2, ids)
	_, err := d.ExecContext(ctx, `UPDATE agent_trigger_dispatches
SET state='pending',next_attempt_at=now(),last_error=$1
WHERE state='sending' AND id IN (`+marks+`)`, append([]any{message}, args...)...)
	return err
}

// CreateTriggeredConversation persists the conversation and its first user turn
// before marking the claimed fires delivered. Replaying a lease can therefore
// return the already-created conversation instead of creating a duplicate one.
func (d *DB) CreateTriggeredConversation(ctx context.Context, agentKey, title, message string, dispatchIDs []int64) (*Conversation, bool, error) {
	if strings.TrimSpace(agentKey) == "" || len(dispatchIDs) == 0 {
		return nil, false, fmt.Errorf("invalid triggered conversation")
	}
	seen := make(map[int64]struct{}, len(dispatchIDs))
	for _, id := range dispatchIDs {
		if id <= 0 {
			return nil, false, fmt.Errorf("invalid trigger dispatch id")
		}
		if _, exists := seen[id]; exists {
			return nil, false, fmt.Errorf("duplicate trigger dispatch id")
		}
		seen[id] = struct{}{}
	}

	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback() //nolint:errcheck // commit makes rollback a no-op

	marks, args := placeholders(1, dispatchIDs)
	rows, err := tx.QueryContext(ctx, `SELECT id,conversation_id FROM agent_trigger_dispatches
WHERE id IN (`+marks+`) FOR UPDATE`, args...)
	if err != nil {
		return nil, false, err
	}
	found := make(map[int64]sql.NullInt64, len(dispatchIDs))
	for rows.Next() {
		var id int64
		var conversationID sql.NullInt64
		if err := rows.Scan(&id, &conversationID); err != nil {
			rows.Close()
			return nil, false, err
		}
		found[id] = conversationID
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, false, err
	}
	if err := rows.Close(); err != nil {
		return nil, false, err
	}
	if len(found) != len(dispatchIDs) {
		return nil, false, fmt.Errorf("trigger dispatch missing")
	}

	var existingID int64
	for _, id := range dispatchIDs {
		conversationID := found[id]
		if !conversationID.Valid {
			if existingID != 0 {
				return nil, false, fmt.Errorf("trigger dispatches have inconsistent conversations")
			}
			continue
		}
		if existingID == 0 {
			existingID = conversationID.Int64
		} else if existingID != conversationID.Int64 {
			return nil, false, fmt.Errorf("trigger dispatches have different conversations")
		}
	}
	if existingID != 0 {
		for _, id := range dispatchIDs {
			if !found[id].Valid {
				return nil, false, fmt.Errorf("trigger dispatches have inconsistent conversations")
			}
		}
		conversation, err := scanConv(tx.QueryRowContext(ctx, `SELECT `+convCols+` FROM conversations WHERE id=$1`, existingID))
		if err != nil {
			return nil, false, fmt.Errorf("load existing triggered conversation: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return nil, false, err
		}
		return &conversation, false, nil
	}

	conversation, err := scanConv(tx.QueryRowContext(ctx, `INSERT INTO conversations(agent_key,title,llm_profile_id)
VALUES($1,$2,NULL) RETURNING `+convCols, agentKey, title))
	if err != nil {
		return nil, false, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO conversation_activities(
conversation_id,worker,kind,summary,detail)
VALUES($1,NULLIF($2,''),NULLIF($3,''),NULLIF($4,''),NULLIF($5,''))`,
		conversation.ID, utf8Clean(agentKey), "user", utf8Clean(triggerDispatchSummary(message, 200)), utf8Clean(message)); err != nil {
		return nil, false, err
	}
	marks, args = placeholders(2, dispatchIDs)
	result, err := tx.ExecContext(ctx, `UPDATE agent_trigger_dispatches
SET state='delivered',conversation_id=$1,delivered_at=now(),next_attempt_at=now(),last_error=''
WHERE state='sending' AND conversation_id IS NULL AND id IN (`+marks+`)`, append([]any{conversation.ID}, args...)...)
	if err != nil {
		return nil, false, err
	}
	updated, err := result.RowsAffected()
	if err != nil {
		return nil, false, err
	}
	if updated != int64(len(dispatchIDs)) {
		return nil, false, fmt.Errorf("trigger dispatch state changed while creating conversation")
	}
	if err := tx.Commit(); err != nil {
		return nil, false, err
	}
	return &conversation, true, nil
}

func triggerDispatchSummary(value string, max int) string {
	value = strings.TrimSpace(value)
	if index := strings.IndexAny(value, "\r\n"); index >= 0 {
		value = value[:index]
	}
	runes := []rune(value)
	if len(runes) > max {
		return string(runes[:max]) + "…"
	}
	return value
}
