package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/wpsec/ARTEX-local/db"
)

const manualReportRecoveryBatch = 20

type taskReportRecoveryResult struct {
	Queued  int64 `json:"queued"`
	Started int   `json:"started"`
}

func reporterRecoveryTrigger(triggers []*db.AgentTrigger) *db.AgentTrigger {
	for _, trigger := range triggers {
		if strings.EqualFold(trigger.AgentKey, "reporter") && trigger.OnToolCall && containsFold(trigger.ToolNames, "report_finding") {
			return trigger
		}
	}
	return nil
}

func (s *Server) startManualReportRecoveries(ctx context.Context, trigger *db.AgentTrigger, taskID int64, limit int) (int, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return 0, fmt.Errorf("报告恢复服务不可用")
	}
	if trigger == nil {
		return 0, fmt.Errorf("Reporter 的 report_finding 触发器未启用")
	}
	hasWork, err := s.m.pg.HasFindingReportRecoveries(ctx, taskID)
	if err != nil {
		return 0, err
	}
	if !hasWork || s.chatAgentForAgent(trigger.AgentKey, nil) == nil {
		return 0, nil
	}
	recoveries, err := s.m.pg.ClaimTaskFindingReportRecoveries(ctx, taskID, limit, reportRecoveryLease)
	if err != nil {
		return 0, err
	}
	started := 0
	for _, recovery := range recoveries {
		if s.StartFindingReportRecovery(recovery, trigger) {
			started++
			continue
		}
		if _, finishErr := s.m.pg.FinishFindingReportRecovery(ctx, *recovery); finishErr != nil {
			return started, fmt.Errorf("回退未入队报告恢复 task=%d finding=%d: %w", recovery.TaskID, recovery.FindingID, finishErr)
		}
	}
	return started, nil
}

// StartFindingReportRecovery queues a manually claimed lease only. The scheduler
// must use startResumedReportRecovery so it cannot inherit the operator exception.
func (s *Server) StartFindingReportRecovery(recovery *db.FindingReportRecovery, trigger *db.AgentTrigger) bool {
	if recovery == nil || trigger == nil || !strings.EqualFold(trigger.AgentKey, "reporter") || s.m == nil {
		return false
	}
	task, ok := s.m.Task(strconv.FormatInt(recovery.TaskID, 10))
	if !ok || manualReportRecoveryAllowed(task) != nil {
		return false
	}
	return s.enqueueTrigger(s.reportRecoveryRun(recovery, trigger), recovery)
}

func manualReportRecoveryAllowed(task *Task) error {
	if task == nil {
		return fmt.Errorf("任务不存在")
	}
	lifecycle := task.lifecycleSnapshot()
	if isTerminalStatus(lifecycle.Status) || db.IsTaskStopState(lifecycle.Status) {
		return fmt.Errorf("终态任务不能撰写报告")
	}
	if !lifecycle.Paused {
		return fmt.Errorf("请先暂停任务，再撰写报告")
	}
	return nil
}

// writeTaskReports explicitly starts report-only recovery for one paused task.
// It never resumes the task's planner or workers, and establishes a new manual
// recovery cycle when automatic retries for incomplete reports were exhausted.
func (s *Server) writeTaskReports(w http.ResponseWriter, r *http.Request) {
	taskID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "bad task id")
		return
	}
	task, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	if err := manualReportRecoveryAllowed(task); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	triggers, err := s.m.pg.ListEnabledTriggers()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	trigger := reporterRecoveryTrigger(triggers)
	if trigger == nil {
		writeErr(w, http.StatusConflict, "Reporter 的 report_finding 触发器未启用")
		return
	}
	if s.chatAgentForAgent(trigger.AgentKey, nil) == nil {
		writeErr(w, http.StatusConflict, "Reporter 没有可用的 LLM 配置；请绑定可用配置或启用全局配置后重试")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	queued, err := s.m.pg.RestartTaskIncompleteFindingReportRecoveries(ctx, taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	started, err := s.startManualReportRecoveries(ctx, trigger, taskID, manualReportRecoveryBatch)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, taskReportRecoveryResult{Queued: queued, Started: started})
}

// Snapshot interrupted conversations while the persisted pause is still visible.
// This only records missing reports, without claiming a lease or calling an LLM.
func (s *Server) deferInterruptedReports(taskID int64) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := s.m.pg.EnqueueTaskIncompleteFindingReportRecoveries(ctx, taskID); err != nil {
		log.Printf("[reporter] 记录暂停任务的未完成报告失败 task=%d: %v", taskID, err)
	}
}

// A manual report can still be writing when the operator resumes the task.
// Both paths reserve the same finding until its completion check has run.
func (s *Server) reserveReportLocked(cfg *triggerBehavior, recovery *db.FindingReportRecovery) func() {
	if cfg.recovering[recovery.FindingID] != 0 {
		return nil
	}
	if cfg.recovering == nil {
		cfg.recovering = make(map[int64]int64)
	}
	cfg.recovering[recovery.FindingID] = recovery.TaskID
	return func() {
		s.queueMu.Lock()
		delete(cfg.recovering, recovery.FindingID)
		s.queueMu.Unlock()
	}
}

// An in-memory hold can precede its database update. Skip it without blocking
// another task's ready report or spending an attempt on the paused task.
func (s *Server) nextResumedReport(ctx context.Context, key string) (*db.FindingReportRecovery, error) {
	rows, err := s.m.pg.QueryContext(ctx, `
SELECT r.finding_id,r.task_id,r.evidence_version
FROM finding_report_recoveries r
JOIN tasks t ON t.id=r.task_id
WHERE r.state IN ('pending','running') AND r.next_attempt_at<=now() AND r.attempts<$1
  AND t.deleted_at IS NULL AND NOT t.paused AND NOT t.queued AND t.status IN ('running','created')
ORDER BY r.next_attempt_at,r.finding_id`, db.FindingReportRecoveryMaxAttempts)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r db.FindingReportRecovery
		if err := rows.Scan(&r.FindingID, &r.TaskID, &r.EvidenceVersion); err != nil {
			return nil, err
		}
		s.queueMu.Lock()
		busy := s.triggerCfg[key].recovering[r.FindingID] != 0
		s.queueMu.Unlock()
		if !busy && !s.reportPaused(r.TaskID) {
			return &r, nil
		}
	}
	return nil, rows.Err()
}

// The legacy claim API is for paused tasks only. Automatic recovery consumes
// the same ledger after resume, pending a free Reporter slot.
func (s *Server) startResumedReportRecovery(ctx context.Context, trigger *db.AgentTrigger) error {
	key := trigger.AgentKey
	recovery, err := s.nextResumedReport(ctx, key)
	if err != nil || recovery == nil {
		return err
	}
	if s.chatAgentForAgent(key, nil) == nil {
		return nil
	}
	parent := s.engine.execContextFor(s.ctx, strconv.FormatInt(recovery.TaskID, 10))
	limit := s.readTriggerBehavior(key).limit()
	s.queueMu.Lock()
	cfg := s.triggerCfg[key]
	if parent.Err() != nil || s.triggerActive[key] >= limit || len(s.triggerQ[key]) != 0 {
		s.queueMu.Unlock()
		return nil
	}
	release := s.reserveReportLocked(&cfg, recovery)
	if release == nil {
		s.queueMu.Unlock()
		return nil
	}
	s.triggerCfg[key] = cfg
	s.triggerActive[key]++
	s.queueMu.Unlock()

	// Reserve before leasing, so a busy reporter never consumes a retry. A
	// competing scheduler or a manual restart can win the conditional update.
	launched := false
	defer func() {
		if !launched {
			release()
			s.finishTrigger(key)
		}
	}()
	var needsReport bool
	pg := s.m.pg
	err = pg.QueryRowContext(parent, `
UPDATE finding_report_recoveries r
SET state='running', attempts=r.attempts+1, next_attempt_at=now()+make_interval(secs=>$1), last_error=''
FROM tasks t, findings f LEFT JOIN finding_delivery_reports d ON d.task_id=f.task_id AND d.finding_id=f.id
WHERE r.finding_id=$2 AND r.task_id=$3 AND r.evidence_version=$4
  AND r.state IN ('pending','running') AND r.next_attempt_at<=now() AND r.attempts<$5
  AND t.id=r.task_id AND t.deleted_at IS NULL AND NOT t.paused AND NOT t.queued AND t.status IN ('running','created')
  AND f.id=r.finding_id AND f.task_id=r.task_id
RETURNING r.attempts,r.node_id,t.description,t.goal, f.evidence_version=r.evidence_version AND (
  NULLIF(btrim(f.report),'') IS NULL OR f.report_evidence_version IS DISTINCT FROM f.evidence_version
  OR NULLIF(btrim(d.content),'') IS NULL OR d.evidence_version IS DISTINCT FROM f.evidence_version)`,
		reportRecoveryLease.Seconds(), recovery.FindingID, recovery.TaskID, recovery.EvidenceVersion,
		db.FindingReportRecoveryMaxAttempts).Scan(&recovery.Attempts, &recovery.NodeID,
		&recovery.TaskDescription, &recovery.TaskGoal, &needsReport)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	item := s.reportRecoveryRun(recovery, trigger)
	suppressed, err := pg.FindingTargetHoneypotSuppressed(recovery.FindingID)
	if err == nil && !suppressed && needsReport && !reportExecutionCancelled(parent) {
		launched = s.goBackground(func() {
			defer release()
			s.runAndPump(parent, item)
		})
	}
	if !launched {
		item.afterRun()
	}
	return err
}
