package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/wpsec/ARTEX-local/agent"
	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/runner"
)

// startTaskStop excludes new work before cancellation and stores the pending
// stop so an interrupted cleanup remains retryable after a restart.
func (s *Server) startTaskStop(ctx context.Context, t *Task, taskID int64) (bool, error) {
	s.concMu.Lock()
	defer s.concMu.Unlock()
	if current, ok := s.m.Task(t.ID); !ok || current != t || s.engine.IsDeleting(t.ID) {
		return false, errors.New("任务正在进行其他停止、归档或删除操作")
	}
	s.m.taskStateMu.Lock()
	defer s.m.taskStateMu.Unlock()
	lifecycle := t.lifecycleSnapshot()
	if isTerminalStatus(lifecycle.Status) && lifecycle.Status != "stopped" {
		return false, errors.New("任务已结束")
	}
	changed, err := s.m.pg.BeginTaskStop(ctx, taskID)
	if err != nil {
		return false, err
	}
	if !changed {
		return false, errors.New("任务状态已变化，无法停止")
	}
	t.updateLifecycle(func(state *taskLifecycleState) {
		state.Status, state.Paused, state.Queued = "stopping", true, false
		state.QueuedAt, state.QueueMode = 0, ""
	})
	if !s.engine.beginTaskBarrier(t.ID, agent.AbortTaskStoppedByUser) {
		return false, errors.New("任务正在进行其他停止、归档或删除操作")
	}
	return true, nil
}

func (s *Server) stopTask(t *Task) (taskControlResult, error) {
	out := taskControlResult{ID: t.ID}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return out, errors.New("任务标识无效")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*taskDeleteDrainTimeout+taskRunnerCloseTimeout)
	defer cancel()
	started, err := s.startTaskStop(ctx, t, taskID)
	if err != nil {
		return out, err
	}
	if !started {
		out.Status = "stopped"
		return out, nil
	}
	defer func() {
		s.engine.AbortDelete(t.ID, t.lifecycleSnapshot().Status == "stopping")
		s.goBackground(s.reconcileConcurrency)
	}()
	out.Status, out.Paused = "stopping", true
	s.cancelTaskChat(t.ID, agent.AbortTaskStoppedByUser)
	s.cancelTaskBoundRuns(taskID)
	drainCtx, endDrain := context.WithTimeout(ctx, taskDeleteDrainTimeout)
	drainErr := s.drainTaskSideQuestions(drainCtx, t.ID)
	if err := s.waitTaskQuiescent(drainCtx, t.ID); err != nil {
		drainErr = errors.Join(drainErr, err)
	}
	endDrain()
	// Release after draining so an in-flight Runner request cannot recreate
	// the environment after a successful close. Still attempt release on timeout.
	var releaseErr error
	needsRunnerRelease := taskRunnerReleaseExpected(t, s.workerCommandRunner) || s.taskRunnerExists(taskID, time.Now())
	if needsRunnerRelease {
		if s.workerCommandRunner == nil {
			releaseErr = errors.New("Sandbox Supervisor 不可用，无法确认沙箱已释放，可重试停止")
		} else if err := s.closeTaskRunnerForTask(ctx, t, taskID, runner.TaskDestructionCauseStoppedByUser); err != nil {
			releaseErr = fmt.Errorf("释放执行环境失败，可重试停止: %w", err)
		} else {
			out.RunnerReleased = true
			if err := s.m.pg.SetTaskSandboxRunnerReleased(taskID, true); err != nil {
				releaseErr = fmt.Errorf("记录执行环境释放状态失败，可重试停止: %w", err)
			}
		}
	}
	if drainErr != nil {
		return out, errors.Join(releaseErr, fmt.Errorf("任务仍在收尾，可重试停止: %w", drainErr))
	}
	s.engine.stopTaskRuntime(t.ID, agent.AbortTaskStoppedByUser)
	if releaseErr != nil {
		return out, releaseErr
	}
	s.m.taskStateMu.Lock()
	changed, err := s.m.pg.FinishTaskStop(ctx, taskID)
	if changed {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Status, state.Paused = "stopped", false
			state.CompletedAt = time.Now().Unix()
		})
	}
	s.m.taskStateMu.Unlock()
	if err != nil {
		return out, fmt.Errorf("保存停止结果失败，可重试停止: %w", err)
	}
	if !changed {
		return out, errors.New("任务状态已变化，可重试停止")
	}
	out.Status, out.Paused = "stopped", false
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: "任务已停止，已保存的成果仍可查看"})
	log.Printf("[task] #%s 已停止", t.ID)
	return out, nil
}

type taskBoundRun struct {
	cancel    context.CancelCauseFunc
	automatic bool
}

// An operator can request work while paused. Stop and deletion still drain it.
func (s *Server) startTaskBoundRun(parent context.Context, taskID int64) (context.Context, func(), bool) {
	return s.registerTaskBoundRun(parent, taskID, nil)
}

// Reaching the goal cancels the workers but leaves their reports to finish.
// A pause (including a closed window) must invalidate the queued execution.
func reportExecutionCancelled(execution context.Context) bool {
	return execution.Err() != nil && !errors.Is(context.Cause(execution), agent.AbortGoalMet)
}

func (s *Server) registerTaskBoundRun(parent context.Context, taskID int64, execution context.Context) (context.Context, func(), bool) {
	if taskID <= 0 {
		return parent, func() {}, true
	}
	s.taskBoundMu.Lock()
	defer s.taskBoundMu.Unlock()
	key := strconv.FormatInt(taskID, 10)
	if execution != nil && (reportExecutionCancelled(execution) || s.reportPaused(taskID)) {
		return parent, func() {}, false
	}
	if _, found := s.m.Task(key); !found || !s.engine.beginTaskOperation(key) {
		return parent, func() {}, false
	}
	ctx, cancel := context.WithCancelCause(parent)
	run := &taskBoundRun{cancel: cancel, automatic: execution != nil}
	var stopWatch func() bool
	if execution != nil {
		// Engine-only pauses and window deadlines can precede the Runner freeze.
		stopWatch = context.AfterFunc(execution, func() {
			if reportExecutionCancelled(execution) {
				cancel(context.Cause(execution))
			}
		})
	}
	if s.taskBoundRuns == nil {
		s.taskBoundRuns = make(map[int64]map[*taskBoundRun]struct{})
	}
	if s.taskBoundRuns[taskID] == nil {
		s.taskBoundRuns[taskID] = make(map[*taskBoundRun]struct{})
	}
	s.taskBoundRuns[taskID][run] = struct{}{}
	return ctx, func() {
		if stopWatch != nil {
			stopWatch()
		}
		cancel(agent.AbortChatTurnFinished)
		s.taskBoundMu.Lock()
		defer s.taskBoundMu.Unlock()
		delete(s.taskBoundRuns[taskID], run)
		if len(s.taskBoundRuns[taskID]) == 0 {
			delete(s.taskBoundRuns, taskID)
		}
		s.engine.decInflight(key)
	}, true
}

func (s *Server) pauseTaskReports(taskID int64) {
	// Do not wait for the asynchronous execution callback before confirming pause.
	s.taskBoundMu.Lock()
	for run := range s.taskBoundRuns[taskID] {
		if run.automatic {
			run.cancel(agent.AbortChatPausedWithTask)
		}
	}
	s.taskBoundMu.Unlock()

	s.queueMu.Lock()
	defer s.queueMu.Unlock()
	for key := range s.triggerQ {
		s.dropQueuedReportsLocked(key, taskID)
	}
}

func (s *Server) cancelTaskBoundRuns(taskID int64) {
	s.taskBoundMu.Lock()
	for run := range s.taskBoundRuns[taskID] {
		run.cancel(agent.AbortTaskStoppedByUser)
	}
	s.taskBoundMu.Unlock()

	s.queueMu.Lock()
	defer s.queueMu.Unlock()
	for key, queue := range s.triggerQ {
		delete(s.triggerCfg[key].reportParents, taskID)
		maps.DeleteFunc(s.triggerCfg[key].recovering, func(_, owner int64) bool { return owner == taskID })
		s.triggerQ[key] = slices.DeleteFunc(queue, func(item triggeredRun) bool { return item.taskID == taskID })
	}
}

func (s *Server) dropQueuedReportsLocked(key string, taskID int64) {
	delete(s.triggerCfg[key].reportParents, taskID)
	s.triggerQ[key] = slices.DeleteFunc(s.triggerQ[key], func(item triggeredRun) bool {
		return item.taskID == taskID && item.automaticReport()
	})
}
