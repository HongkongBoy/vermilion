<<<<<<< ours
// scheduler.go：agent 触发器的调度循环，按事件与间隔触发 agent 运行。
// 主要函数/类型：
//   - Scheduler / newScheduler / Run / init：调度器本体、启动循环与各事件水位线的初始化。
//   - step：每轮扫描启用触发器并分派六类触发。
//   - fireIntervals / fireFindings / fireGoals / fireTaskTimeouts / fireTaskCreates / fireToolCalls：按间隔、新发现、目标达成、任务超时、任务创建、工具调用触发 agent。
//   - firedGoalSet / saveFiredGoalSet / mustState：已触发目标集合与调度状态的持久化读写。
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"vermilion/agent"
	"vermilion/db"
	"vermilion/xlog" // 【P-LOG·M1】step 吞错修复
)

// Scheduler drives P3 triggers: on each tick it fires due interval triggers and
// scans for new findings / newly-met goals (any task) to fire event triggers.
// Each fire enqueues a NEW conversation on the agent's per-agent trigger queue
// (StartTriggeredRun): fires for the same agent run one at a time in FIFO order,
// distinct agents still run concurrently. State is persisted (per-trigger last_fire
// + finding watermark + fired-goal set) so a restart resumes without double-firing.
// Triggers only attach to CUSTOM agents.
type Scheduler struct {
	s                          *Server
	pg                         *db.DB
	tick                       time.Duration
	lastFindingInvocationSweep time.Time
}

const (
	schedKeyLastFinding    = "last_finding_id"    // watermark: max finding node id fired for
	schedKeyFiredGoals     = "fired_goals"        // JSON array of goal node ids already fired
	schedKeyLastTimeout    = "last_timeout_id"    // watermark: max task id fired for task timeout
	schedKeyLastToolCall   = "last_toolcall_id"   // watermark: max activity id fired for tool call
	schedKeyLastTaskCreate = "last_taskcreate_id" // watermark: max task id fired for task create

	findingInvocationRetryAfter = 10 * time.Minute
	findingInvocationSweepLimit = 50
)

func newScheduler(s *Server) *Scheduler {
	return &Scheduler{s: s, pg: s.m.pg, tick: 5 * time.Second}
}

// Run loops until ctx is done, ticking the scheduler. Started once from server New.
func (sc *Scheduler) Run(ctx context.Context) {
	if sc.pg == nil {
		return
	}
	sc.init()
	t := time.NewTicker(sc.tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			sc.s.reconcileConcurrency() // 并发上限:有空位就把排队任务补位启动
			sc.step()
		}
	}
}

// init seeds the watermarks on first run so pre-existing findings/goals don't all
// fire at once — only events created AFTER the scheduler first starts count.
func (sc *Scheduler) init() {
	if sc.mustState(schedKeyLastFinding) == "" {
		var maxID int64
		if evs, err := sc.pg.NewFindingsSince(0); err == nil {
			for _, e := range evs {
				if e.NodeID > maxID {
					maxID = e.NodeID
				}
			}
		}
		_ = sc.pg.SetSchedState(schedKeyLastFinding, strconv.FormatInt(maxID, 10))
	}
	if sc.mustState(schedKeyFiredGoals) == "" {
		set := map[int64]bool{}
		if evs, err := sc.pg.MetGoals(); err == nil {
			for _, e := range evs {
				set[e.NodeID] = true
			}
		}
		sc.saveFiredGoalSet(set)
	}
	if sc.mustState(schedKeyLastTimeout) == "" {
		var maxID int64
		if evs, err := sc.pg.TimedOutTasksSince(0); err == nil {
			for _, e := range evs {
				if e.NodeID > maxID {
					maxID = e.NodeID
				}
			}
		}
		_ = sc.pg.SetSchedState(schedKeyLastTimeout, strconv.FormatInt(maxID, 10))
	}
	if sc.mustState(schedKeyLastToolCall) == "" {
		var maxID int64
		if evs, err := sc.pg.NewToolCallsSince(0); err == nil {
			for _, e := range evs {
				if e.NodeID > maxID {
					maxID = e.NodeID
				}
			}
		}
		_ = sc.pg.SetSchedState(schedKeyLastToolCall, strconv.FormatInt(maxID, 10))
	}
	if sc.mustState(schedKeyLastTaskCreate) == "" {
		var maxID int64
		if evs, err := sc.pg.NewTasksSince(0); err == nil {
			for _, e := range evs {
				if e.NodeID > maxID {
					maxID = e.NodeID
				}
			}
		}
		_ = sc.pg.SetSchedState(schedKeyLastTaskCreate, strconv.FormatInt(maxID, 10))
	}
}

func (sc *Scheduler) step() {
	sc.retryFindingInvocations(time.Now())
	triggers, err := sc.pg.ListEnabledTriggers()
	if err != nil {
		// 【P-LOG·M1】此前直接 return → 触发器整体失效时完全无痕。去重限流防刷屏。
		xlog.Oncef("scheduler-step", 5*time.Minute, xlog.LevelError,
			"[trigger] scheduler step: ListEnabledTriggers: %v", err)
		return
	}
	if len(triggers) == 0 {
		return
	}
	sc.fireIntervals(triggers)
	sc.fireFindings(triggers)
	sc.fireGoals(triggers)
	sc.fireTaskTimeouts(triggers)
	sc.fireToolCalls(triggers)
	sc.fireTaskCreates(triggers)
}

// retryFindingInvocations re-enqueues only durable dispatches whose downstream
// conversation has not been created. It does not track downstream completion.
func (sc *Scheduler) retryFindingInvocations(now time.Time) {
	if !sc.lastFindingInvocationSweep.IsZero() && now.Sub(sc.lastFindingInvocationSweep) < findingInvocationRetryAfter {
		return
	}
	sc.lastFindingInvocationSweep = now
	pending, err := sc.pg.PendingFindingInvocations(findingInvocationRetryAfter, findingInvocationSweepLimit)
	if err != nil {
		log.Printf("[finding-dispatch] list pending retries failed: %v", err)
		return
	}
	for _, inv := range pending {
		claimed, err := sc.pg.ClaimFindingInvocationRetry(inv.AgentKey, inv.FindingID, findingInvocationRetryAfter)
		if err != nil {
			log.Printf("[finding-dispatch] claim retry failed: agent=%s finding=%d err=%v", inv.AgentKey, inv.FindingID, err)
			continue
		}
		if !claimed {
			continue
		}
		accepted, err := sc.s.enqueueFindingInvocation(inv)
		if err != nil {
			log.Printf("[finding-dispatch] retry failed: agent=%s finding=%d err=%v", inv.AgentKey, inv.FindingID, err)
			continue
		}
		if !accepted {
			log.Printf("[finding-dispatch] retry queue unavailable: agent=%s finding=%d", inv.AgentKey, inv.FindingID)
		}
	}
}

// fireIntervals fires triggers whose interval has elapsed since last_fire.
func (sc *Scheduler) fireIntervals(triggers []*db.AgentTrigger) {
	now := time.Now()
	for _, tr := range triggers {
		if tr.IntervalSec <= 0 {
			continue
		}
		due := tr.LastFire == nil || now.Sub(*tr.LastFire) >= time.Duration(tr.IntervalSec)*time.Second
		if !due {
			continue
		}
		_ = sc.pg.TouchTriggerFire(tr.ID)
		ctx := "\n\n【本次为定时触发】" + now.Format(" 2006-01-02 15:04:05 MST")
		sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("定时触发 · %s", now.Format("15:04")), tr.IntervalMessage+ctx, 0, false, "", "")
	}
}

func findingTriggerContext(e db.TaskEvent) string {
	mode := agent.ExecutionModeFromGoal(e.TaskGoal + "\n" + e.TaskDesc)
	ctx := fmt.Sprintf("\n\n【本次由任务发现 finding 触发】\n执行模式: %s\n发现: [%s/%s] %s",
		mode, e.VulnClass, e.Severity, e.Summary)
	if e.FindingID > 0 {
		ctx += fmt.Sprintf("\nfinding_id: %d", e.FindingID)
	}
	return ctx
}

// fireFindings fires on_finding triggers for findings above the persisted
// watermark (monotonic node id → no double-fire across restarts).
func (sc *Scheduler) fireFindings(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnFinding {
			want = append(want, tr)
		}
	}
	last, _ := strconv.ParseInt(sc.mustState(schedKeyLastFinding), 10, 64)
	events, err := sc.pg.NewFindingsSince(last)
	if err != nil || len(events) == 0 {
		return
	}
	// Advance the watermark whether or not any on_finding trigger is active: a
	// finding fires only for triggers live at the moment it appears. Otherwise a
	// trigger enabled later would replay the entire historical backlog at once.
	maxID := last
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		msgCtx := findingTriggerContext(e)
		for _, tr := range want {
			// 【二开·P-LOG·O2】INFO 记命中（排障：finding 触发了哪个 agent）。
			log.Printf("[scheduler] finding 触发命中：agent %s ← task#%d node#%d [%s/%s]", tr.AgentKey, e.TaskID, e.NodeID, e.VulnClass, e.Severity)
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("finding 触发 · task#%d", e.TaskID), tr.FindingMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
	_ = sc.pg.SetSchedState(schedKeyLastFinding, strconv.FormatInt(maxID, 10))
}

// fireGoals fires on_goal_met triggers for met goals not yet in the fired set.
func (sc *Scheduler) fireGoals(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnGoalMet {
			want = append(want, tr)
		}
	}
	events, err := sc.pg.MetGoals()
	if err != nil || len(events) == 0 {
		return
	}
	// Mark goals as consumed whether or not a trigger is active, so enabling an
	// on_goal_met trigger later doesn't replay every already-met goal.
	fired := sc.firedGoalSet()
	changed := false
	for _, e := range events {
		if fired[e.NodeID] {
			continue
		}
		fired[e.NodeID] = true
		changed = true
		if len(want) == 0 {
			continue
		}
		msgCtx := fmt.Sprintf("\n\n【本次由任务完成目标触发】\n达成目标: %s", e.Summary)
		for _, tr := range want {
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("目标触发 · task#%d", e.TaskID), tr.GoalMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
	if changed {
		sc.saveFiredGoalSet(fired)
	}
}

// fireTaskTimeouts fires on_task_timeout triggers for tasks that newly reached
// status='timeout' above the persisted watermark (task id → no double-fire).
func (sc *Scheduler) fireTaskTimeouts(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnTaskTimeout {
			want = append(want, tr)
		}
	}
	last, _ := strconv.ParseInt(sc.mustState(schedKeyLastTimeout), 10, 64)
	events, err := sc.pg.TimedOutTasksSince(last)
	if err != nil || len(events) == 0 {
		return
	}
	// Advance the watermark even with no active trigger — see fireFindings.
	maxID := last
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		msgCtx := "\n\n【本次由任务超时触发】"
		for _, tr := range want {
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("超时触发 · task#%d", e.TaskID), tr.TaskTimeoutMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
	_ = sc.pg.SetSchedState(schedKeyLastTimeout, strconv.FormatInt(maxID, 10))
}

// fireTaskCreates fires on_task_create triggers for tasks newly created above the
// persisted watermark (task id → no double-fire across restarts).
func (sc *Scheduler) fireTaskCreates(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnTaskCreate {
			want = append(want, tr)
		}
	}
	last, _ := strconv.ParseInt(sc.mustState(schedKeyLastTaskCreate), 10, 64)
	events, err := sc.pg.NewTasksSince(last)
	if err != nil || len(events) == 0 {
		return
	}
	// Advance the watermark even with no active trigger — see fireFindings.
	maxID := last
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		msgCtx := "\n\n【本次由任务创建触发】"
		for _, tr := range want {
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("任务创建触发 · task#%d", e.TaskID), tr.TaskCreateMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
	_ = sc.pg.SetSchedState(schedKeyLastTaskCreate, strconv.FormatInt(maxID, 10))
}

// fireToolCalls fires on_tool_call triggers for tool calls (tool_result rows) above
// the persisted watermark whose tool name is in the trigger's selected set. The fire
// message carries the task id/desc/goal + tool name + (truncated) input & output.
func (sc *Scheduler) fireToolCalls(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnToolCall && len(tr.ToolNames) > 0 {
			want = append(want, tr)
		}
	}
	last, _ := strconv.ParseInt(sc.mustState(schedKeyLastToolCall), 10, 64)
	events, err := sc.pg.NewToolCallsSince(last)
	if err != nil || len(events) == 0 {
		return
	}
	// Advance the watermark even with no active trigger — see fireFindings.
	maxID := last
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		// A failed finding write has no committed finding to report. Keep other
		// tool-error triggers available for user-defined automation.
		if e.ToolIsErr && e.Tool == "report_finding" {
			continue
		}
		errTag := ""
		if e.ToolIsErr {
			errTag = "[error] "
		}
		msgCtx := fmt.Sprintf("\n\n【本次由工具调用触发】\n工具: %s\n入参: %s\n返回: %s%s",
			e.Tool, trunc(e.ToolInput, 1500), errTag, trunc(e.ToolOutput, 1500))
		for _, tr := range want {
			if !containsFold(tr.ToolNames, e.Tool) {
				continue
			}
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("工具触发 · %s · task#%d", e.Tool, e.TaskID), tr.ToolCallMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
	_ = sc.pg.SetSchedState(schedKeyLastToolCall, strconv.FormatInt(maxID, 10))
}

// containsFold reports whether name is in set (case-insensitive).
func containsFold(set []string, name string) bool {
	for _, s := range set {
		if strings.EqualFold(s, name) {
			return true
		}
	}
	return false
}

// trunc caps s to max runes, appending an ellipsis + original length when cut.
func trunc(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + fmt.Sprintf("…(已截断,共 %d 字)", len(r))
}

func (sc *Scheduler) mustState(key string) string {
	v, _ := sc.pg.GetSchedState(key)
	return v
}

func (sc *Scheduler) firedGoalSet() map[int64]bool {
	out := map[int64]bool{}
	raw := sc.mustState(schedKeyFiredGoals)
	if raw == "" {
		return out
	}
	var ids []int64
	if json.Unmarshal([]byte(raw), &ids) == nil {
		for _, id := range ids {
			out[id] = true
		}
	}
	return out
}

func (sc *Scheduler) saveFiredGoalSet(set map[int64]bool) {
	ids := make([]int64, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}
	b, _ := json.Marshal(ids)
	if err := sc.pg.SetSchedState(schedKeyFiredGoals, string(b)); err != nil {
		log.Printf("[scheduler] save fired goals failed: %v", err)
	}
}
=======
package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/notify"
)

// Scheduler drives P3 triggers: on each tick it fires due interval triggers and
// scans for new findings / newly-met goals (any task) to fire event triggers.
// Every fire first becomes a durable dispatch. The process-local queue still owns
// per-agent ordering and merging, but it no longer decides whether an event survives
// a restart. Triggers only attach to CUSTOM agents.
type Scheduler struct {
	s    *Server
	pg   *db.DB
	tick time.Duration
}

const (
	schedKeyLastFinding    = "last_finding_id"    // watermark: max finding node id fired for
	schedKeyFiredGoals     = "fired_goals"        // JSON array of goal node ids already fired
	schedKeyLastTimeout    = "last_timeout_id"    // watermark: max task id fired for task timeout
	schedKeyLastToolCall   = "last_toolcall_id"   // watermark: max activity id fired for tool call
	schedKeyLastTaskCreate = "last_taskcreate_id" // watermark: max task id fired for task create
	triggerDispatchBatch   = 100
	triggerDispatchLease   = 30 * time.Second
	candidateApprovalLease = 2 * time.Minute
	reportRecoveryLease    = 20 * time.Minute
)

func newScheduler(s *Server) *Scheduler {
	return &Scheduler{s: s, pg: s.m.pg, tick: 5 * time.Second}
}

// Run loops until ctx is done, ticking the scheduler. Started once from server New.
func (sc *Scheduler) Run(ctx context.Context) {
	if sc.pg == nil {
		return
	}
	// Freezing a Runner can take several seconds. Keep this check independent
	// of trigger leases and do not overlap consecutive sweeps.
	sc.s.goBackground(func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				sc.checkLowYield(ctx, time.Now())
			}
		}
	})
	initialized := false
	if err := sc.init(ctx); err != nil {
		log.Printf("[scheduler] 初始化 Trigger 投递状态失败，将重试: %v", err)
	} else {
		initialized = true
	}
	t := time.NewTicker(sc.tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if !initialized {
				if err := sc.init(ctx); err != nil {
					log.Printf("[scheduler] 初始化 Trigger 投递状态失败，将重试: %v", err)
					continue
				}
				initialized = true
			}
			sc.s.reconcileConcurrency() // 并发上限:有空位就把排队任务补位启动
			sc.step()
		}
	}
}

var errTaskLowYield = errors.New("任务在设置的时间窗口内没有新增发现，已触发自动暂停")

func (sc *Scheduler) checkLowYield(ctx context.Context, now time.Time) {
	cfg := readLowYieldSettings(sc.pg)
	if cfg.Minutes == 0 {
		return
	}
	cutoff := now.Add(-time.Duration(cfg.Minutes) * time.Minute)
	for _, task := range sc.s.m.List() {
		if ctx.Err() != nil {
			return
		}
		// A newly admitted task can keep the persisted "created" state for
		// its entire run. Use the same live status shown to operators.
		if !sc.s.engine.Started(task.ID) || sc.s.engine.IsDeleting(task.ID) || sc.s.resolvedTaskStatus(task) != "running" {
			continue
		}
		id, err := parseTaskID(task.ID)
		if err != nil {
			continue
		}
		claimed, err := sc.recordLowYield(ctx, id, cutoff, cfg)
		if err != nil {
			log.Printf("[scheduler] 任务 %d 无新增发现提醒保存失败，将在下轮重试", id)
			continue
		}
		if !claimed || !cfg.AutoPause {
			continue
		}
		result, err := sc.s.applyTaskControlWithCause(task, "pause", errTaskLowYield)
		summary := fmt.Sprintf("连续 %d 分钟没有新增发现，任务已自动暂停。", cfg.Minutes)
		if err != nil || !result.Paused {
			summary = "无新增发现触发自动暂停，未能确认暂停和沙箱冻结状态，请检查任务。"
		}
		sc.s.engine.emitActivity(task, db.Activity{Worker: "system", Kind: "text", Summary: summary, IsError: err != nil})
	}
}

func (sc *Scheduler) recordLowYield(parent context.Context, taskID int64, cutoff time.Time, cfg lowYieldSettings) (bool, error) {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	tx, err := sc.pg.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	// Admission and resume update the task row, including tasks without a
	// first_run_at. Never count time spent queued or paused toward this window.
	// Never act on a pause switch that was disabled while earlier tasks were
	// checked. A concurrent settings save takes priority over this sweep.
	var lastID int64
	var currentSettings string
	err = tx.QueryRowContext(ctx, `
		SELECT COALESCE(f.last_id, 0), cfg.value
		FROM tasks t
		JOIN settings cfg ON cfg.key=$3
		CROSS JOIN LATERAL (
			SELECT MAX(id) AS last_id, MAX(created_at) AS last_at FROM findings WHERE task_id=t.id
		) f
		WHERE t.id=$1 AND t.status IN ('created','running') AND NOT t.paused AND NOT t.queued
		  AND t.deleted_at IS NULL AND t.archived_at IS NULL
		  AND GREATEST(t.first_run_at, t.updated_at, t.created_at, f.last_at) <= $2
		FOR UPDATE OF t SKIP LOCKED FOR SHARE OF cfg SKIP LOCKED`, taskID, cutoff, settingLowYield).Scan(&lastID, &currentSettings)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var current lowYieldSettings
	if json.Unmarshal([]byte(currentSettings), &current) != nil || current != cfg || current.Minutes <= 0 {
		return false, nil
	}

	// Deleting a finding, restarting the scheduler or editing a report must
	// not re-arm a notification. Only a newly created finding advances the key.
	key := "low_yield/" + strconv.FormatInt(taskID, 10)
	var claimed string
	err = tx.QueryRowContext(ctx, `INSERT INTO scheduler_state(key, value) VALUES ($1, $2)
		ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value
		WHERE scheduler_state.value::bigint < EXCLUDED.value::bigint
		RETURNING value`, key, strconv.FormatInt(lastID, 10)).Scan(&claimed)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	summary := fmt.Sprintf("任务连续 %d 分钟没有新增发现。", cfg.Minutes)
	if cfg.AutoPause {
		summary += "已触发自动暂停，请核对任务与沙箱状态。"
	}
	if !db.RecordTaskNotificationEventTx(ctx, tx, notify.EventTaskLLMError, notify.Snapshot{
		Kind: notify.EventTaskLLMError, LLMErrorKind: notify.LowYieldAlert, TaskID: taskID,
		Name: fmt.Sprintf("任务 #%d 无新增发现", taskID), VulnClass: "任务用量提醒", Severity: "medium", Summary: summary,
	}) {
		return false, errors.New("无新增发现通知写入失败")
	}
	return true, tx.Commit()
}

// init seeds missing watermarks so a first deployment does not replay historical
// events. All missing values are committed together; a failed seed is retried before
// the scheduler processes live events.
func (sc *Scheduler) init(ctx context.Context) error {
	state := map[string]string{}
	if value, err := sc.schedulerState(schedKeyLastFinding); err != nil {
		return err
	} else if value == "" {
		var maxID int64
		evs, err := sc.pg.NewFindingsSince(0)
		if err != nil {
			return fmt.Errorf("seed finding watermark: %w", err)
		}
		for _, e := range evs {
			if e.NodeID > maxID {
				maxID = e.NodeID
			}
		}
		state[schedKeyLastFinding] = strconv.FormatInt(maxID, 10)
	}
	if value, err := sc.schedulerState(schedKeyFiredGoals); err != nil {
		return err
	} else if value == "" {
		set := map[int64]bool{}
		evs, err := sc.pg.MetGoals()
		if err != nil {
			return fmt.Errorf("seed goal watermark: %w", err)
		}
		for _, e := range evs {
			set[e.NodeID] = true
		}
		state[schedKeyFiredGoals] = marshalFiredGoalSet(set)
	}
	if value, err := sc.schedulerState(schedKeyLastTimeout); err != nil {
		return err
	} else if value == "" {
		var maxID int64
		evs, err := sc.pg.TimedOutTasksSince(0)
		if err != nil {
			return fmt.Errorf("seed timeout watermark: %w", err)
		}
		for _, e := range evs {
			if e.NodeID > maxID {
				maxID = e.NodeID
			}
		}
		state[schedKeyLastTimeout] = strconv.FormatInt(maxID, 10)
	}
	if value, err := sc.schedulerState(schedKeyLastToolCall); err != nil {
		return err
	} else if value == "" {
		var maxID int64
		evs, err := sc.pg.NewToolCallsSince(0)
		if err != nil {
			return fmt.Errorf("seed tool-call watermark: %w", err)
		}
		for _, e := range evs {
			if e.NodeID > maxID {
				maxID = e.NodeID
			}
		}
		state[schedKeyLastToolCall] = strconv.FormatInt(maxID, 10)
	}
	if value, err := sc.schedulerState(schedKeyLastTaskCreate); err != nil {
		return err
	} else if value == "" {
		var maxID int64
		evs, err := sc.pg.NewTasksSince(0)
		if err != nil {
			return fmt.Errorf("seed task-create watermark: %w", err)
		}
		for _, e := range evs {
			if e.NodeID > maxID {
				maxID = e.NodeID
			}
		}
		state[schedKeyLastTaskCreate] = strconv.FormatInt(maxID, 10)
	}
	if len(state) == 0 {
		return nil
	}
	_, err := sc.pg.PersistTriggerDispatches(ctx, nil, state, nil)
	return err
}

func (sc *Scheduler) step() {
	if approved, released, err := sc.pg.RecoverTaskCyberspaceCandidateApprovals(sc.schedulerContext(), false, candidateApprovalLease); err != nil {
		log.Printf("[scheduler] 恢复中断的候选审批失败: %v", err)
	} else if approved > 0 || released > 0 {
		log.Printf("[scheduler] 已恢复候选审批：完成 %d，回退待复核 %d", approved, released)
	}
	sc.dispatchTriggerRuns()
	triggers, err := sc.pg.ListEnabledTriggers()
	if err != nil {
		log.Printf("[scheduler] 读取启用 Trigger 失败: %v", err)
		return
	}
	if len(triggers) == 0 {
		return
	}
	// Reporter work must identify a committed finding. Timers, task events and
	// arbitrary tool output cannot authorize a new report.
	ordinary := make([]*db.AgentTrigger, 0, len(triggers))
	for _, tr := range triggers {
		if !strings.EqualFold(tr.AgentKey, "reporter") {
			ordinary = append(ordinary, tr)
		}
	}
	sc.fireIntervals(ordinary)
	sc.fireFindings(ordinary)
	sc.fireGoals(ordinary)
	sc.fireTaskTimeouts(ordinary)
	sc.fireToolCalls(ordinary)
	sc.fireTaskCreates(ordinary)
	sc.recoverIncompleteFindingReports(triggers)
	sc.dispatchTriggerRuns()
}

func (sc *Scheduler) dispatchTriggerRuns() {
	if sc.s == nil || sc.pg == nil {
		return
	}
	ctx := sc.schedulerContext()
	keys, err := sc.pg.PendingTriggerDispatchAgentKeys(ctx)
	if err != nil {
		log.Printf("[scheduler] 读取待投递 Trigger Agent 失败: %v", err)
		return
	}
	readyKeys := make([]string, 0, len(keys))
	for _, key := range keys {
		if sc.s.chatAgentForAgent(key, nil) != nil {
			readyKeys = append(readyKeys, key)
		}
	}
	if len(readyKeys) == 0 {
		return
	}
	dispatches, err := sc.pg.ClaimTriggerDispatchesForAgents(ctx, triggerDispatchBatch, triggerDispatchLease, readyKeys)
	if err != nil {
		log.Printf("[scheduler] 领取 Trigger 投递失败: %v", err)
		return
	}
	for _, dispatch := range dispatches {
		item := triggeredRun{agentKey: dispatch.AgentKey, taskID: dispatch.TaskID}
		if item.automaticReport() && sc.s.reportPaused(item.taskID) {
			continue
		}
		if sc.s.StartTriggeredDispatchRun(dispatch) {
			continue
		}
		log.Printf("[scheduler] Trigger 投递 %d 未能进入本地队列，将在租约到期后继续", dispatch.ID)
	}
}

func (sc *Scheduler) schedulerContext() context.Context {
	if sc.s != nil && sc.s.ctx != nil {
		return sc.s.ctx
	}
	return context.Background()
}

// recoverIncompleteFindingReports uses a database-backed recovery ledger. A
// reporter run is acknowledged only after both report forms were actually saved;
// an interrupted process therefore resumes one leased finding instead of flooding
// the reporter with every historical missing report on each restart.
func (sc *Scheduler) recoverIncompleteFindingReports(triggers []*db.AgentTrigger) {
	reporterTrigger := reporterRecoveryTrigger(triggers)
	if reporterTrigger == nil || sc.s == nil || sc.pg == nil {
		return
	}
	if err := sc.s.startResumedReportRecovery(sc.schedulerContext(), reporterTrigger); err != nil {
		log.Printf("[reporter] 启动已恢复任务的报告补写失败: %v", err)
	}
}

// fireIntervals fires triggers whose interval has elapsed since last_fire.
func (sc *Scheduler) fireIntervals(triggers []*db.AgentTrigger) {
	now := time.Now()
	for _, tr := range triggers {
		if tr.IntervalSec <= 0 {
			continue
		}
		due := tr.LastFire == nil || now.Sub(*tr.LastFire) >= time.Duration(tr.IntervalSec)*time.Second
		if !due {
			continue
		}
		ctx := "\n\n【本次为定时触发】" + now.Format(" 2006-01-02 15:04:05 MST")
		slot := now.UTC().Unix() / int64(tr.IntervalSec)
		dispatch := db.TriggerDispatch{
			TriggerID: tr.ID, DedupeKey: fmt.Sprintf("interval:%d", slot), AgentKey: tr.AgentKey,
			Title: fmt.Sprintf("定时触发 · %s", now.Format("15:04")), Message: tr.IntervalMessage + ctx,
		}
		if _, err := sc.pg.PersistTriggerDispatches(sc.schedulerContext(), []db.TriggerDispatch{dispatch}, nil, []int64{tr.ID}); err != nil {
			log.Printf("[scheduler] 持久化定时 Trigger %d 失败: %v", tr.ID, err)
		}
	}
}

// fireFindings fires on_finding triggers for findings above the persisted
// watermark (monotonic node id → no double-fire across restarts).
func (sc *Scheduler) fireFindings(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnFinding && !strings.EqualFold(tr.AgentKey, "reporter") {
			want = append(want, tr)
		}
	}
	last, ok := sc.schedulerCursor(schedKeyLastFinding)
	if !ok {
		return
	}
	events, err := sc.pg.NewFindingsSince(last)
	if err != nil {
		log.Printf("[scheduler] 读取 finding Trigger 事件失败: %v", err)
		return
	}
	if len(events) == 0 {
		return
	}
	// Advance the watermark whether or not any on_finding trigger is active: a
	// finding fires only for triggers live at the moment it appears. Otherwise a
	// trigger enabled later would replay the entire historical backlog at once.
	maxID := last
	dispatches := make([]db.TriggerDispatch, 0, len(events)*len(want))
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		msgCtx := fmt.Sprintf("\n\n【本次由任务发现 finding 触发】\n发现: [%s/%s] %s",
			e.VulnClass, e.Severity, e.Summary)
		for _, tr := range want {
			dispatches = append(dispatches, db.TriggerDispatch{
				TriggerID: tr.ID, DedupeKey: fmt.Sprintf("finding:%d", e.NodeID), AgentKey: tr.AgentKey,
				Title: fmt.Sprintf("finding 触发 · task#%d", e.TaskID), Message: tr.FindingMessage + msgCtx,
				TaskID: e.TaskID, Mergeable: true, TaskDesc: e.TaskDesc, TaskGoal: e.TaskGoal,
			})
		}
	}
	if _, err := sc.pg.PersistTriggerDispatches(sc.schedulerContext(), dispatches, map[string]string{schedKeyLastFinding: strconv.FormatInt(maxID, 10)}, nil); err != nil {
		log.Printf("[scheduler] 持久化 finding Trigger 失败: %v", err)
	}
}

// fireGoals fires on_goal_met triggers for met goals not yet in the fired set.
func (sc *Scheduler) fireGoals(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnGoalMet {
			want = append(want, tr)
		}
	}
	events, err := sc.pg.MetGoals()
	if err != nil {
		log.Printf("[scheduler] 读取目标达成 Trigger 事件失败: %v", err)
		return
	}
	if len(events) == 0 {
		return
	}
	// Mark goals as consumed whether or not a trigger is active, so enabling an
	// on_goal_met trigger later doesn't replay every already-met goal.
	fired, ok := sc.firedGoalSet()
	if !ok {
		return
	}
	changed := false
	dispatches := make([]db.TriggerDispatch, 0, len(events)*len(want))
	for _, e := range events {
		if fired[e.NodeID] {
			continue
		}
		fired[e.NodeID] = true
		changed = true
		if len(want) == 0 {
			continue
		}
		msgCtx := fmt.Sprintf("\n\n【本次由任务完成目标触发】\n达成目标: %s", e.Summary)
		for _, tr := range want {
			dispatches = append(dispatches, db.TriggerDispatch{
				TriggerID: tr.ID, DedupeKey: fmt.Sprintf("goal:%d", e.NodeID), AgentKey: tr.AgentKey,
				Title: fmt.Sprintf("目标触发 · task#%d", e.TaskID), Message: tr.GoalMessage + msgCtx,
				TaskID: e.TaskID, Mergeable: true, TaskDesc: e.TaskDesc, TaskGoal: e.TaskGoal,
			})
		}
	}
	if changed {
		if _, err := sc.pg.PersistTriggerDispatches(sc.schedulerContext(), dispatches, map[string]string{schedKeyFiredGoals: marshalFiredGoalSet(fired)}, nil); err != nil {
			log.Printf("[scheduler] 持久化目标达成 Trigger 失败: %v", err)
		}
	}
}

// fireTaskTimeouts fires on_task_timeout triggers for tasks that newly reached
// status='timeout' above the persisted watermark (task id → no double-fire).
func (sc *Scheduler) fireTaskTimeouts(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnTaskTimeout {
			want = append(want, tr)
		}
	}
	last, ok := sc.schedulerCursor(schedKeyLastTimeout)
	if !ok {
		return
	}
	events, err := sc.pg.TimedOutTasksSince(last)
	if err != nil {
		log.Printf("[scheduler] 读取任务超时 Trigger 事件失败: %v", err)
		return
	}
	if len(events) == 0 {
		return
	}
	// Advance the watermark even with no active trigger — see fireFindings.
	maxID := last
	dispatches := make([]db.TriggerDispatch, 0, len(events)*len(want))
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		msgCtx := "\n\n【本次由任务超时触发】"
		for _, tr := range want {
			dispatches = append(dispatches, db.TriggerDispatch{
				TriggerID: tr.ID, DedupeKey: fmt.Sprintf("task_timeout:%d", e.NodeID), AgentKey: tr.AgentKey,
				Title: fmt.Sprintf("超时触发 · task#%d", e.TaskID), Message: tr.TaskTimeoutMessage + msgCtx,
				TaskID: e.TaskID, Mergeable: true, TaskDesc: e.TaskDesc, TaskGoal: e.TaskGoal,
			})
		}
	}
	if _, err := sc.pg.PersistTriggerDispatches(sc.schedulerContext(), dispatches, map[string]string{schedKeyLastTimeout: strconv.FormatInt(maxID, 10)}, nil); err != nil {
		log.Printf("[scheduler] 持久化任务超时 Trigger 失败: %v", err)
	}
}

// fireTaskCreates fires on_task_create triggers for tasks newly created above the
// persisted watermark (task id → no double-fire across restarts).
func (sc *Scheduler) fireTaskCreates(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnTaskCreate {
			want = append(want, tr)
		}
	}
	last, ok := sc.schedulerCursor(schedKeyLastTaskCreate)
	if !ok {
		return
	}
	events, err := sc.pg.NewTasksSince(last)
	if err != nil {
		log.Printf("[scheduler] 读取任务创建 Trigger 事件失败: %v", err)
		return
	}
	if len(events) == 0 {
		return
	}
	// Advance the watermark even with no active trigger — see fireFindings.
	maxID := last
	dispatches := make([]db.TriggerDispatch, 0, len(events)*len(want))
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		msgCtx := "\n\n【本次由任务创建触发】"
		for _, tr := range want {
			dispatches = append(dispatches, db.TriggerDispatch{
				TriggerID: tr.ID, DedupeKey: fmt.Sprintf("task_create:%d", e.NodeID), AgentKey: tr.AgentKey,
				Title: fmt.Sprintf("任务创建触发 · task#%d", e.TaskID), Message: tr.TaskCreateMessage + msgCtx,
				TaskID: e.TaskID, Mergeable: true, TaskDesc: e.TaskDesc, TaskGoal: e.TaskGoal,
			})
		}
	}
	if _, err := sc.pg.PersistTriggerDispatches(sc.schedulerContext(), dispatches, map[string]string{schedKeyLastTaskCreate: strconv.FormatInt(maxID, 10)}, nil); err != nil {
		log.Printf("[scheduler] 持久化任务创建 Trigger 失败: %v", err)
	}
}

// fireToolCalls fires on_tool_call triggers for tool calls (tool_result rows) above
// the persisted watermark whose tool name is in the trigger's selected set. The fire
// message carries the task id/desc/goal + tool name + (truncated) input & output.
func (sc *Scheduler) fireToolCalls(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnToolCall && len(tr.ToolNames) > 0 && !strings.EqualFold(tr.AgentKey, "reporter") {
			want = append(want, tr)
		}
	}
	last, ok := sc.schedulerCursor(schedKeyLastToolCall)
	if !ok {
		return
	}
	events, err := sc.pg.NewToolCallsSince(last)
	if err != nil {
		log.Printf("[scheduler] 读取工具调用 Trigger 事件失败: %v", err)
		return
	}
	if len(events) == 0 {
		return
	}
	// Advance the watermark even with no active trigger — see fireFindings.
	maxID := last
	dispatches := make([]db.TriggerDispatch, 0, len(events)*len(want))
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		errTag := ""
		if e.ToolIsErr {
			errTag = "[error] "
		}
		msgCtx := fmt.Sprintf("\n\n【本次由工具调用触发】\n工具: %s\n入参: %s\n返回: %s%s",
			e.Tool, trunc(e.ToolInput, 1500), errTag, trunc(e.ToolOutput, 1500))
		for _, tr := range want {
			if !containsFold(tr.ToolNames, e.Tool) {
				continue
			}
			dispatches = append(dispatches, db.TriggerDispatch{
				TriggerID: tr.ID, DedupeKey: fmt.Sprintf("tool_call:%d", e.NodeID), AgentKey: tr.AgentKey,
				Title: fmt.Sprintf("工具触发 · %s · task#%d", e.Tool, e.TaskID), Message: tr.ToolCallMessage + msgCtx,
				TaskID: e.TaskID, Mergeable: true, TaskDesc: e.TaskDesc, TaskGoal: e.TaskGoal,
			})
		}
	}
	if _, err := sc.pg.PersistTriggerDispatches(sc.schedulerContext(), dispatches, map[string]string{schedKeyLastToolCall: strconv.FormatInt(maxID, 10)}, nil); err != nil {
		log.Printf("[scheduler] 持久化工具调用 Trigger 失败: %v", err)
	}
}

// containsFold reports whether name is in set (case-insensitive).
func containsFold(set []string, name string) bool {
	for _, s := range set {
		if strings.EqualFold(s, name) {
			return true
		}
	}
	return false
}

// trunc caps s to max runes, appending an ellipsis + original length when cut.
func trunc(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + fmt.Sprintf("…(已截断,共 %d 字)", len(r))
}

func (sc *Scheduler) schedulerState(key string) (string, error) {
	value, err := sc.pg.GetSchedState(key)
	if err != nil {
		return "", fmt.Errorf("read scheduler state %q: %w", key, err)
	}
	return value, nil
}

// mustState remains for focused scheduler tests and diagnostic callers. Runtime
// scheduling paths use schedulerState/schedulerCursor so database failures stop
// watermark advancement instead of being silently converted into an empty value.
func (sc *Scheduler) mustState(key string) string {
	value, err := sc.schedulerState(key)
	if err != nil {
		log.Printf("[scheduler] 读取状态 %q 失败: %v", key, err)
		return ""
	}
	return value
}

func (sc *Scheduler) schedulerCursor(key string) (int64, bool) {
	raw, err := sc.schedulerState(key)
	if err != nil {
		log.Printf("[scheduler] 读取游标失败: %v", err)
		return 0, false
	}
	if raw == "" {
		return 0, true
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		log.Printf("[scheduler] 游标 %q 无效: %v", key, err)
		return 0, false
	}
	return value, true
}

func (sc *Scheduler) firedGoalSet() (map[int64]bool, bool) {
	out := map[int64]bool{}
	raw, err := sc.schedulerState(schedKeyFiredGoals)
	if err != nil {
		log.Printf("[scheduler] 读取目标游标失败: %v", err)
		return nil, false
	}
	if raw == "" {
		return out, true
	}
	var ids []int64
	if err := json.Unmarshal([]byte(raw), &ids); err != nil {
		log.Printf("[scheduler] 目标游标无效: %v", err)
		return nil, false
	}
	for _, id := range ids {
		out[id] = true
	}
	return out, true
}

func marshalFiredGoalSet(set map[int64]bool) string {
	ids := make([]int64, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}
	b, _ := json.Marshal(ids) // []int64 cannot fail to marshal.
	return string(b)
}
>>>>>>> theirs
