package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strconv"
	"time"

	"github.com/wpsec/ARTEX-local/agent"
	pgdb "github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/runner"
)

var ErrHoneypotAuditUnavailable = errors.New("蜜罐识别与规避事件存储不可用")

const runnerIntegrityStoreTimeout = 5 * time.Second

func (s *Server) handleRunnerIntegritySignal(signal agent.RunnerIntegritySignal) {
	if !validRunnerIntegritySignal(signal) {
		log.Printf("[runner] 忽略无效完整性事件：task=%d", signal.TaskID)
		return
	}
	task, found := s.m.Task(strconv.FormatInt(signal.TaskID, 10))
	if !found || !task.AntiHoneypotEnabled {
		return
	}
	if status := task.lifecycleSnapshot().Status; isTerminalStatus(status) || pgdb.IsTaskStopState(status) || s.engine.IsDeleting(task.ID) {
		return
	}
	task.integrityInProgress.Add(1)
	defer task.integrityInProgress.Add(-1)
	s.engine.Pause(task.ID, agent.AbortHoneypotDetected)
	closeResult := s.engine.beginIntegrityRunnerClose(signal.TaskID)
	s.cancelTaskChat(task.ID, agent.AbortChatPausedWithTask)
	s.concMu.Lock()
	defer s.concMu.Unlock()
	if current, ok := s.m.Task(task.ID); !ok || current != task {
		return
	}
	if status := task.lifecycleSnapshot().Status; isTerminalStatus(status) || pgdb.IsTaskStopState(status) || s.engine.IsDeleting(task.ID) {
		return
	}
	if err := s.engine.finishIntegrityPause(task, pgdb.TaskSecurityEventInput{
		TaskID: signal.TaskID, IntentID: signal.IntentID, Source: "worker_runner", EventType: signal.EventType,
		Severity: "critical", Detail: signal.Detail,
	}, closeResult); err != nil {
		log.Printf("[runner] 任务 %d 完整性事件处置未完成: %v", signal.TaskID, err)
	}
	if task.lifecycleSnapshot().Paused {
		s.goBackground(s.reconcileConcurrency)
	}
}

// TripHoneypot is the only task-wide stop path exposed to an isolated Worker
// Runner. It stops execution before attempting audit persistence: a delayed or
// unavailable database must never let a suspicious task keep running.
//
// detail must be a short classifier label, never raw environment data, command
// input/output, headers, tokens, or target response content.
func (e *Engine) TripHoneypot(t *Task, intentID int64, source, eventType, detail string) error {
	if t == nil {
		return fmt.Errorf("task is required")
	}
	if !t.AntiHoneypotEnabled {
		return nil
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return fmt.Errorf("invalid task id %q", t.ID)
	}

	// A single task execution context covers parallel workers, so this interrupts
	// every in-flight Planner/Worker call before any remote or database work.
	e.pendingIntegrityPause.Store(t.ID, true)
	e.Pause(t.ID, agent.AbortHoneypotDetected)
	return e.finishIntegrityPause(t, pgdb.TaskSecurityEventInput{
		TaskID: taskID, IntentID: intentID, Source: source, EventType: eventType,
		Severity: "critical", Detail: detail,
	}, e.beginIntegrityRunnerClose(taskID))
}

func (e *Engine) beginIntegrityRunnerClose(taskID int64) <-chan error {
	closeResult := make(chan error, 1)
	go func() {
		if e.runnerTaskClose == nil {
			closeResult <- errors.New("Sandbox Supervisor 无法释放任务执行环境")
			return
		}
		closeResult <- e.runnerTaskClose(taskID, runner.TaskDestructionCauseHoneypotDetected)
	}()
	return closeResult
}

func (e *Engine) finishIntegrityPause(t *Task, event pgdb.TaskSecurityEventInput, closeResult <-chan error) error {
	e.pendingIntegrityPause.Store(t.ID, true)
	if e.m == nil || e.m.pg == nil {
		return errors.Join(ErrHoneypotAuditUnavailable, <-closeResult)
	}
	pauseCtx, cancelPause := context.WithTimeout(context.Background(), runnerIntegrityStoreTimeout)
	pauseErr := e.m.applyTaskPause(pauseCtx, t.ID, true)
	cancelPause()
	if pauseErr != nil {
		pauseErr = fmt.Errorf("持久化任务暂停: %w", pauseErr)
	}
	eventCtx, cancelEvent := context.WithTimeout(context.Background(), runnerIntegrityStoreTimeout)
	_, eventErr := e.m.pg.AppendTaskSecurityEventContext(eventCtx, event)
	cancelEvent()
	if eventErr != nil {
		eventErr = fmt.Errorf("记录蜜罐识别与规避事件: %w", eventErr)
	}
	closeErr := <-closeResult
	stateCtx, cancelState := context.WithTimeout(context.Background(), runnerIntegrityStoreTimeout)
	releaseStateErr := e.m.pg.SetTaskSandboxRunnerReleasedContext(stateCtx, event.TaskID, closeErr == nil)
	cancelState()
	if closeErr != nil {
		closeErr = fmt.Errorf("释放任务执行环境未确认: %w", closeErr)
	}
	var releaseEventErr error
	// 暂停状态未落库时，必须保留重启后的安全恢复标记。
	if event.Source == "worker_runner" && pauseErr == nil && eventErr == nil && closeErr == nil && releaseStateErr == nil {
		releaseCtx, cancelRelease := context.WithTimeout(context.Background(), runnerIntegrityStoreTimeout)
		_, releaseEventErr = e.m.pg.AppendTaskSecurityEventContext(releaseCtx, pgdb.TaskSecurityEventInput{
			TaskID: event.TaskID, Source: "worker_runner", EventType: "runner_integrity_released",
			Severity: "info", Detail: "classification=runner_cleanup_confirmed",
		})
		cancelRelease()
		if releaseEventErr != nil {
			releaseEventErr = fmt.Errorf("记录 Runner 完整性回收确认失败: %w", releaseEventErr)
		}
	}
	if pauseErr == nil && closeErr == nil && releaseStateErr == nil && eventErr == nil && releaseEventErr == nil {
		e.pendingIntegrityPause.Delete(t.ID)
	}
	return errors.Join(pauseErr, closeErr, releaseStateErr, eventErr, releaseEventErr)
}
