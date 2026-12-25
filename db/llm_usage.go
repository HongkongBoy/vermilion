// llm_usage.go：LLM 调用计量表（llm_usage）的写入与按模型/配置/天的聚合查询。
// 主要函数/类型：
//   - LLMUsage：一次 LLM 调用的计量行，只含维度（模型/token/配置），不含内容。
//   - EnsureLLMUsageTable / InsertLLMUsage：建表与写入计量行（写失败不阻断调用）。
//   - TokenByModel / UsageByProfile：按模型与按配置 profile 聚合 token 用量。
//   - UsageDaily / JudgeUsageStats：按天的用量序列与 judge worker 用量统计。
//   - ParseExpID：从会话 id 字符串解析 exploration id（失败返回 0）。
package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"time"
)

// LLMUsage is one lightweight LLM-call metering row — the always-on usage ledger,
// distinct from llm_records (which stores full request/response bodies and is a
// gated debug feature). One row per completion call, written on both success and
// error, so token accounting is complete even for interrupted/failed runs. Carries
// only the dimensions needed to slice token spend (model / profile / task / agent),
// never any prompt or response content.
type LLMUsage struct {
	TaskID        string `json:"task_id"`        // task registry id (matches llm_records.task_id)
	ExplorationID int64  `json:"exploration_id"` // exploration id parsed from the session (0 = unknown/non-task)
	Worker        string `json:"worker"`         // agent lane: worker / planner / mainagent / goals
	Model         string `json:"model"`
	ProfileName   string `json:"profile_name"`
	LatencyMs     int    `json:"latency_ms"`
	InputTokens   int    `json:"input_tokens"`
	OutputTokens  int    `json:"output_tokens"`
	CacheRead     int    `json:"cache_read"`
	CacheWrite    int    `json:"cache_write"`
	Status        string `json:"status"` // ok | error
	ReviewPending bool   `json:"-"`
}

const llmUsageSchema = `
CREATE TABLE IF NOT EXISTS llm_usage (
    id             BIGSERIAL PRIMARY KEY,
    ts             TIMESTAMPTZ NOT NULL DEFAULT now(),
    task_id        TEXT,
    exploration_id BIGINT,
    worker         TEXT,
    model          TEXT,
    profile_name   TEXT,
    latency_ms     INTEGER,
    input_tokens   INTEGER NOT NULL DEFAULT 0,
    output_tokens  INTEGER NOT NULL DEFAULT 0,
    cache_read     INTEGER NOT NULL DEFAULT 0,
    cache_write    INTEGER NOT NULL DEFAULT 0,
    status         TEXT
);
CREATE INDEX IF NOT EXISTS idx_llm_usage_task  ON llm_usage(task_id);
CREATE INDEX IF NOT EXISTS idx_llm_usage_model ON llm_usage(task_id, model);
CREATE INDEX IF NOT EXISTS idx_llm_usage_exp   ON llm_usage(exploration_id);
CREATE TABLE IF NOT EXISTS task_llm_usage_reservations (
    id              BIGSERIAL PRIMARY KEY,
    task_id         TEXT NOT NULL,
    reserved_tokens BIGINT NOT NULL CHECK (reserved_tokens >= 0),
    state           TEXT NOT NULL CHECK (state IN ('in_flight','uncertain')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_task_llm_usage_reservations_task
    ON task_llm_usage_reservations(task_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_task_llm_usage_reservations_in_flight
    ON task_llm_usage_reservations(task_id) WHERE state='in_flight';
`

// EnsureLLMUsageTable creates the llm_usage metering table if it does not exist.
func (d *DB) EnsureLLMUsageTable() error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	if _, err := tx.Exec(llmUsageSchema); err != nil {
		return err
	}
	return tx.Commit()
}

// InsertLLMUsage appends one metering row. Best-effort: callers log and continue on
// error (a lost metering row must never break the LLM call).
func (d *DB) InsertLLMUsage(u *LLMUsage) error {
	if u.InputTokens < 0 || u.OutputTokens < 0 {
		return errors.New("模型返回的 Token 用量不能为负数")
	}
	var expID any
	if u.ExplorationID > 0 {
		expID = u.ExplorationID
	}
	const insertUsage = `
INSERT INTO llm_usage(task_id, exploration_id, worker, model, profile_name, latency_ms, input_tokens, output_tokens, cache_read, cache_write, status)
VALUES (NULLIF($1,''),$2,NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),$6,$7,$8,$9,$10,$11)`
	args := []any{u.TaskID, expID, u.Worker, u.Model, u.ProfileName,
		u.LatencyMs, u.InputTokens, u.OutputTokens, u.CacheRead, u.CacheWrite, u.Status}
	if u.ReviewPending {
		id := mustPositiveTaskID(u.TaskID)
		if id == 0 || strconv.FormatInt(id, 10) != u.TaskID {
			return errors.New("待核对用量缺少有效任务编号")
		}
		// 只在缺失用量时锁定任务行。账本不能先于待核对标记提交。
		_, err := d.Exec(`WITH pending AS (
			UPDATE tasks SET token_usage_review_pending=true
			WHERE id=$12 AND deleted_at IS NULL AND token_limit>0
		) `+insertUsage, append(args, id)...)
		return err
	}
	_, err := d.Exec(insertUsage, args...)
	return err
}

// BeginTaskLLMUsageReservation remains for legacy records and archive compatibility.
func (d *DB) BeginTaskLLMUsageReservation(ctx context.Context, taskID string, reservedTokens int64) (int64, error) {
	parsedTaskID := mustPositiveTaskID(taskID)
	if parsedTaskID <= 0 || reservedTokens <= 0 {
		return 0, errors.New("invalid task token reservation")
	}
	taskID = strconv.FormatInt(parsedTaskID, 10)
	var id int64
	err := d.QueryRowContext(ctx, `INSERT INTO task_llm_usage_reservations(task_id,reserved_tokens,state)
VALUES($1,$2,'in_flight') RETURNING id`, taskID, reservedTokens).Scan(&id)
	return id, err
}

func mustPositiveTaskID(taskID string) int64 {
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return 0
	}
	return id
}

// SettleTaskLLMUsageReservation writes measured usage and updates its reservation
// atomically so a failed write cannot lose both the charge and its safety hold.
func (d *DB) SettleTaskLLMUsageReservation(ctx context.Context, reservationID int64, usage *LLMUsage, complete bool) error {
	if reservationID <= 0 || usage == nil || usage.InputTokens < 0 || usage.OutputTokens < 0 ||
		int64(usage.OutputTokens) > int64(^uint64(0)>>1)-int64(usage.InputTokens) {
		return errors.New("invalid task token reservation settlement")
	}
	parsedTaskID := mustPositiveTaskID(usage.TaskID)
	if parsedTaskID <= 0 {
		return errors.New("invalid task token reservation owner")
	}
	taskID := strconv.FormatInt(parsedTaskID, 10)
	var expID any
	if usage.ExplorationID > 0 {
		expID = usage.ExplorationID
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.ExecContext(ctx, `INSERT INTO llm_usage(task_id, exploration_id, worker, model, profile_name, latency_ms, input_tokens, output_tokens, cache_read, cache_write, status)
VALUES (NULLIF($1,''),$2,NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),$6,$7,$8,$9,$10,$11)`,
		usage.TaskID, expID, usage.Worker, usage.Model, usage.ProfileName,
		usage.LatencyMs, usage.InputTokens, usage.OutputTokens, usage.CacheRead, usage.CacheWrite, usage.Status); err != nil {
		return err
	}
	var result sql.Result
	if complete {
		result, err = tx.ExecContext(ctx, `DELETE FROM task_llm_usage_reservations WHERE id=$1 AND task_id=$2`, reservationID, taskID)
	} else {
		known := int64(usage.InputTokens) + int64(usage.OutputTokens)
		result, err = tx.ExecContext(ctx, `UPDATE task_llm_usage_reservations
SET state='uncertain', reserved_tokens=GREATEST(reserved_tokens-$2,0)
WHERE id=$1 AND task_id=$3`, reservationID, known, taskID)
	}
	if err != nil {
		return err
	}
	if changed, rowsErr := result.RowsAffected(); rowsErr != nil {
		return rowsErr
	} else if changed != 1 {
		return fmt.Errorf("task token reservation %d is missing", reservationID)
	}
	return tx.Commit()
}

// RecoverTaskLLMUsageReservations updates legacy reservation state for old records.
func (d *DB) RecoverTaskLLMUsageReservations(ctx context.Context) ([]string, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	rows, err := tx.QueryContext(ctx, `UPDATE task_llm_usage_reservations SET state='uncertain'
WHERE state='in_flight' RETURNING task_id`)
	if err != nil {
		return nil, err
	}
	var taskIDs []string
	for rows.Next() {
		var taskID string
		if err := rows.Scan(&taskID); err != nil {
			rows.Close()
			return nil, err
		}
		taskIDs = append(taskIDs, taskID)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return taskIDs, nil
}

// RecoverTaskLLMUsageReservation updates legacy reservation state for one task.
func (d *DB) RecoverTaskLLMUsageReservation(ctx context.Context, taskID string) error {
	if mustPositiveTaskID(taskID) <= 0 {
		return errors.New("invalid task id for token reservation recovery")
	}
	_, err := d.ExecContext(ctx, `UPDATE task_llm_usage_reservations SET state='uncertain'
WHERE task_id=$1 AND state='in_flight'`, taskID)
	return err
}

// TaskLLMTokenReservationTotal returns legacy rows; quota decisions use only measured
// input and output tokens.
func (d *DB) TaskLLMTokenReservationTotal(ctx context.Context, taskID string) (int64, error) {
	var total int64
	err := d.QueryRowContext(ctx, `SELECT COALESCE(SUM(reserved_tokens),0)
FROM task_llm_usage_reservations WHERE task_id=$1 AND state='uncertain'`, taskID).Scan(&total)
	return total, err
}

// TaskLLMTokenTotal returns the billable input + output token count from the
// always-on ledger. Cache tokens are subsets of input tokens and must not be added
// again.
func (d *DB) TaskLLMTokenTotal(taskID string) (int64, error) {
	return d.TaskLLMTokenTotalContext(context.Background(), taskID)
}

func (d *DB) TaskLLMTokenTotalContext(ctx context.Context, taskID string) (int64, error) {
	var total int64
	err := d.QueryRowContext(ctx, `SELECT
		COALESCE(SUM(input_tokens::bigint + output_tokens::bigint),0)
		FROM llm_usage WHERE task_id=$1 OR ($1='' AND task_id IS NULL)`, taskID).Scan(&total)
	return total, err
}

// TaskLLMTokenTotalsContext 只统计已记账的用量。
func (d *DB) TaskLLMTokenTotalsContext(ctx context.Context, taskIDs []string) (map[string]int64, error) {
	totals := make(map[string]int64, len(taskIDs))
	if len(taskIDs) == 0 {
		return totals, nil
	}
	rows, err := d.QueryContext(ctx, `SELECT task_id, SUM(input_tokens::bigint + output_tokens::bigint)
		FROM llm_usage WHERE task_id = ANY($1::text[]) GROUP BY task_id`, taskIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var used int64
		if err := rows.Scan(&id, &used); err != nil {
			return nil, err
		}
		totals[id] = used
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return totals, nil
}

// TaskTokenBudget 在同一数据库快照中读取已知用量和未处理的核量要求。
type TaskTokenBudget struct {
	Used          int64
	ReviewPending bool
}

func (d *DB) TaskTokenBudgetsContext(ctx context.Context, taskIDs []string) (map[string]TaskTokenBudget, error) {
	ids := make([]int64, 0, len(taskIDs))
	for _, id := range taskIDs {
		ids = append(ids, mustPositiveTaskID(id))
	}
	rows, err := d.QueryContext(ctx, `SELECT t.id, t.token_usage_review_pending,
		COALESCE(SUM(u.input_tokens::bigint + u.output_tokens::bigint),0)
		FROM tasks t LEFT JOIN llm_usage u ON u.task_id=t.id::text AND u.task_id=ANY($2::text[])
		WHERE t.id=ANY($1::bigint[]) AND t.deleted_at IS NULL
		GROUP BY t.id`, ids, taskIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	budgets := make(map[string]TaskTokenBudget, len(ids))
	for rows.Next() {
		var id int64
		var budget TaskTokenBudget
		if err := rows.Scan(&id, &budget.ReviewPending, &budget.Used); err != nil {
			return nil, err
		}
		budgets[strconv.FormatInt(id, 10)] = budget
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return budgets, nil
}

// TaskLLMTokenUsage returns the per-task token breakdown from the same ledger as
// TaskLLMTokenTotal. Cache tokens are subsets of input tokens and are not billable
// additions to the total.
func (d *DB) TaskLLMTokenUsage(taskID string) (TokenUsage, error) {
	var usage TokenUsage
	err := d.QueryRow(`SELECT COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
	COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0)
FROM llm_usage WHERE COALESCE(task_id,'')=$1`, taskID).Scan(
		&usage.InputTokens, &usage.OutputTokens, &usage.CacheReadTokens, &usage.CacheWriteTokens)
	return usage, err
}

// TokenByModel aggregates a task's LLM token usage grouped by model, most-used
// first, from the always-on llm_usage ledger. taskID is the task registry id.
// Accurate even with per-agent model bindings, pool rotation/failover, and
// interrupted runs, since every call (success or error) is metered.
func (d *DB) TokenByModel(taskID string) ([]ModelTokenStat, error) {
	rows, err := d.Query(`
SELECT COALESCE(NULLIF(model,''),'(unknown)') AS model, COUNT(*) AS calls,
       COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
       COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0)
FROM llm_usage
WHERE COALESCE(task_id,'') = $1
GROUP BY model
ORDER BY SUM(input_tokens) + SUM(output_tokens) DESC, model`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ModelTokenStat{}
	for rows.Next() {
		var m ModelTokenStat
		if err := rows.Scan(&m.Model, &m.Calls, &m.InputTokens, &m.OutputTokens,
			&m.CacheReadTokens, &m.CacheWriteTokens); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ProfileUsage aggregates the whole ledger's token spend for one LLM profile
// (global, all tasks). Powers the dashboard's per-profile token card (new source).
type ProfileUsage struct {
	ProfileName      string `json:"profile_name"`
	Calls            int    `json:"calls"`
	Tasks            int    `json:"tasks"`
	InputTokens      int    `json:"input_tokens"`
	OutputTokens     int    `json:"output_tokens"`
	CacheReadTokens  int    `json:"cache_read_tokens"`
	CacheWriteTokens int    `json:"cache_write_tokens"`
}

// UsageByProfile returns global token spend grouped by profile name, most-used
// first. profile_name may be empty for calls made on env/non-persisted configs.
func (d *DB) UsageByProfile() ([]ProfileUsage, error) {
	rows, err := d.Query(`
SELECT COALESCE(profile_name,'') AS profile_name, COUNT(*) AS calls,
       COUNT(DISTINCT task_id) AS tasks,
       COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
       COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0)
FROM llm_usage
GROUP BY profile_name
ORDER BY SUM(input_tokens) + SUM(output_tokens) DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ProfileUsage{}
	for rows.Next() {
		var p ProfileUsage
		if err := rows.Scan(&p.ProfileName, &p.Calls, &p.Tasks,
			&p.InputTokens, &p.OutputTokens, &p.CacheReadTokens, &p.CacheWriteTokens); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	archived, err := d.archivedTaskAggregates()
	if err != nil {
		return nil, err
	}
	byName := make(map[string]ProfileUsage, len(out))
	for _, current := range out {
		byName[current.ProfileName] = current
	}
	for _, aggregate := range archived {
		for _, cold := range aggregate.TokenProfiles {
			current := byName[cold.ProfileName]
			current.ProfileName = cold.ProfileName
			current.Calls += cold.Calls
			current.Tasks += cold.Tasks
			current.InputTokens += cold.InputTokens
			current.OutputTokens += cold.OutputTokens
			current.CacheReadTokens += cold.CacheReadTokens
			current.CacheWriteTokens += cold.CacheWriteTokens
			byName[cold.ProfileName] = current
		}
	}
	out = out[:0]
	for _, current := range byName {
		out = append(out, current)
	}
	sort.Slice(out, func(i, j int) bool {
		left := out[i].InputTokens + out[i].OutputTokens
		right := out[j].InputTokens + out[j].OutputTokens
		if left != right {
			return left > right
		}
		return out[i].ProfileName < out[j].ProfileName
	})
	return out, nil
}

// ProfileDayUsage is one (profile, UTC calendar day) token bucket for the daily
// chart. Unlike the activity-based chart, ts is the real call time, so this is
// actual per-day consumption rather than tokens bucketed by task creation date.
type ProfileDayUsage struct {
	ProfileName     string `json:"profile_name"`
	Date            string `json:"date"` // YYYY-MM-DD (UTC)
	InputTokens     int    `json:"input_tokens"`
	OutputTokens    int    `json:"output_tokens"`
	CacheReadTokens int    `json:"cache_read_tokens"`
}

// UsageDaily returns per-(profile, day) token buckets for the past `days` days
// (default 365 when days<=0), so the dashboard can slice by profile + range.
func (d *DB) UsageDaily(days int) ([]ProfileDayUsage, error) {
	if days <= 0 {
		days = 365
	}
	rows, err := d.Query(`
SELECT COALESCE(profile_name,'') AS profile_name,
       to_char(ts AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS day,
       COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), COALESCE(SUM(cache_read),0)
FROM llm_usage
WHERE ts >= now() - ($1 * interval '1 day')
GROUP BY profile_name, day
ORDER BY day`, days)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ProfileDayUsage{}
	for rows.Next() {
		var p ProfileDayUsage
		if err := rows.Scan(&p.ProfileName, &p.Date, &p.InputTokens, &p.OutputTokens, &p.CacheReadTokens); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	archived, err := d.archivedTaskAggregates()
	if err != nil {
		return nil, err
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -days).Format("2006-01-02")
	byKey := make(map[string]ProfileDayUsage, len(out))
	for _, current := range out {
		byKey[current.ProfileName+"\x00"+current.Date] = current
	}
	for _, aggregate := range archived {
		for _, cold := range aggregate.TokenDaily {
			if cold.Date < cutoff {
				continue
			}
			key := cold.ProfileName + "\x00" + cold.Date
			current := byKey[key]
			current.ProfileName = cold.ProfileName
			current.Date = cold.Date
			current.InputTokens += cold.InputTokens
			current.OutputTokens += cold.OutputTokens
			current.CacheReadTokens += cold.CacheReadTokens
			byKey[key] = current
		}
	}
	out = out[:0]
	for _, current := range byKey {
		out = append(out, current)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Date != out[j].Date {
			return out[i].Date < out[j].Date
		}
		return out[i].ProfileName < out[j].ProfileName
	})
	return out, nil
}

// JudgeDayUsage is one UTC-day token bucket for the intercept fallback judge,
// for the config page's recent-spend sparkline.
type JudgeDayUsage struct {
	Date         string `json:"date"` // YYYY-MM-DD (UTC)
	Calls        int    `json:"calls"`
	InputTokens  int    `json:"input_tokens"`
	OutputTokens int    `json:"output_tokens"`
}

// JudgeUsage is the cumulative token spend of the intercept fallback judge
// (worker='judge' rows in the always-on ledger), plus a recent daily series.
type JudgeUsage struct {
	Calls            int             `json:"calls"`
	InputTokens      int             `json:"input_tokens"`
	OutputTokens     int             `json:"output_tokens"`
	CacheReadTokens  int             `json:"cache_read_tokens"`
	CacheWriteTokens int             `json:"cache_write_tokens"`
	Daily            []JudgeDayUsage `json:"daily"`
}

// JudgeUsageStats returns the fallback judge's all-time token totals and a
// per-day series over the past `days` days (default 30). Sourced from the
// always-on llm_usage ledger, so it is accurate across pool rotation and
// interrupted/failed judge calls. days only bounds the daily series; totals are
// all-time.
func (d *DB) JudgeUsageStats(days int) (JudgeUsage, error) {
	if days <= 0 {
		days = 30
	}
	var u JudgeUsage
	err := d.QueryRow(`
SELECT COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
       COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0)
FROM llm_usage
WHERE worker = 'judge'`).Scan(&u.Calls, &u.InputTokens, &u.OutputTokens,
		&u.CacheReadTokens, &u.CacheWriteTokens)
	if err != nil {
		return JudgeUsage{}, err
	}
	rows, err := d.Query(`
SELECT to_char(ts AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS day,
       COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0)
FROM llm_usage
WHERE worker = 'judge' AND ts >= now() - ($1 * interval '1 day')
GROUP BY day
ORDER BY day`, days)
	if err != nil {
		return JudgeUsage{}, err
	}
	defer rows.Close()
	u.Daily = []JudgeDayUsage{}
	for rows.Next() {
		var day JudgeDayUsage
		if err := rows.Scan(&day.Date, &day.Calls, &day.InputTokens, &day.OutputTokens); err != nil {
			return JudgeUsage{}, err
		}
		u.Daily = append(u.Daily, day)
	}
	if err := rows.Err(); err != nil {
		return JudgeUsage{}, err
	}
	return u, nil
}

// ParseExpID turns the exploration-id segment parsed from a session string into an
// int64 (0 when empty/non-numeric, e.g. chat sessions keyed by conversation id).
func ParseExpID(s string) int64 {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}
