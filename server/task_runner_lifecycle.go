package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"strconv"
	"time"

	"vermilion/agent"
	"vermilion/db"
	"vermilion/runner"
)

const taskRunnerCloseTimeout = 5 * time.Second

type taskRunnerSnapshot struct {
	metrics     runner.SandboxMetrics
	active      map[int64]*runner.SandboxTaskMetric
	partial     *runner.SandboxMetrics
	partialLive map[int64]time.Time
}

func (snapshot *taskRunnerSnapshot) overview() runner.SandboxMetrics {
	if snapshot.partial != nil {
		return *snapshot.partial
	}
	return snapshot.metrics
}

func (s *Server) observeTaskRunners(metrics runner.SandboxMetrics, receivedAt time.Time) bool {
	if metrics.CollectedAt.IsZero() || metrics.CollectedAt.After(receivedAt) || receivedAt.Sub(metrics.CollectedAt) > sandboxMetricsCacheMaxAge {
		return false
	}
	metrics.Tasks = append([]runner.SandboxTaskMetric(nil), metrics.Tasks...)
	active := make(map[int64]*runner.SandboxTaskMetric, len(metrics.Tasks))
	for i := range metrics.Tasks {
		metric := &metrics.Tasks[i]
		if metric.DestroyedAt == nil {
			if metric.TaskID <= 0 || active[metric.TaskID] != nil {
				return false
			}
			active[metric.TaskID] = metric
		}
	}
	if metrics.ActiveRunners < 0 {
		return false
	}
	// 定时轮询和手动暂停后的刷新可能乱序返回，迟到的响应不能覆盖更新的证据。
	next := &taskRunnerSnapshot{metrics: metrics, active: active}
	for {
		current := s.taskRunners.Load()
		if current != nil && !metrics.CollectedAt.After(current.overview().CollectedAt) {
			return false
		}
		if metrics.ActiveRunners > len(active) {
			// 缺项不能清除或延长其他容器的存活证据。只有完整采样可以重新确认冻结或释放。
			next = &taskRunnerSnapshot{partial: &metrics, partialLive: make(map[int64]time.Time, len(active))}
			if current != nil {
				next.metrics, next.active = current.metrics, maps.Clone(current.active)
				for id, seen := range current.partialLive {
					if taskRunnerEvidenceFresh(seen, receivedAt) {
						next.partialLive[id] = seen
					}
				}
			}
			for id, observed := range active {
				next.partialLive[id] = metrics.CollectedAt
				previous := current.runner(id)
				if previous != nil && !previous.PauseUnconfirmed && (observed.PauseUnconfirmed || previous.Paused != observed.Paused) {
					uncertain := *observed
					uncertain.Paused, uncertain.PauseUnconfirmed = false, true
					next.active[id] = &uncertain
				}
			}
		}
		if s.taskRunners.CompareAndSwap(current, next) {
			return next.partial == nil
		}
	}
}

func taskRunnerEvidenceFresh(collectedAt, now time.Time) bool {
	age := now.Sub(collectedAt)
	return !collectedAt.IsZero() && age >= 0 && age <= 2*sandboxMetricsPollInterval
}

func (s *Server) taskRunnerSnapshotAt(now time.Time) *taskRunnerSnapshot {
	if s == nil {
		return nil
	}
	snapshot := s.taskRunners.Load()
	if snapshot == nil || !taskRunnerEvidenceFresh(snapshot.metrics.CollectedAt, now) {
		return nil
	}
	return snapshot
}

func (s *Server) taskRunnerObservationAt(taskID int64, now time.Time) (metric *runner.SandboxTaskMetric, hasFreshComplete bool) {
	if s == nil {
		return nil, false
	}
	snapshot := s.taskRunners.Load()
	if snapshot == nil {
		return nil, false
	}
	hasFreshComplete = taskRunnerEvidenceFresh(snapshot.metrics.CollectedAt, now)
	if hasFreshComplete {
		metric = snapshot.active[taskID]
	}
	if metric == nil && taskRunnerEvidenceFresh(snapshot.partialLive[taskID], now) {
		metric = &runner.SandboxTaskMetric{TaskID: taskID, PauseUnconfirmed: true}
	}
	return metric, hasFreshComplete
}

func (s *Server) taskRunnerExists(taskID int64, now time.Time) bool {
	metric, _ := s.taskRunnerObservationAt(taskID, now)
	return metric != nil
}

func (snapshot *taskRunnerSnapshot) runner(taskID int64) *runner.SandboxTaskMetric {
	if snapshot == nil {
		return nil
	}
	return snapshot.active[taskID]
}

func taskRunnerUnfrozen(exists, frozen bool) bool {
	return exists && !frozen
}

func taskRunnerFrozen(metric *runner.SandboxTaskMetric) bool {
	return metric != nil && metric.Paused && !metric.PauseUnconfirmed
}

func taskRunnerPaused(status string, active, frozen bool, sandboxError string) bool {
	return status == "paused" && active && frozen && sandboxError == ""
}

func taskRunnerReleaseExpected(task *Task, commandRunner agent.WorkerCommandRunner) bool {
	if task == nil {
		return false
	}
	_, hasCauseAwareCloser := commandRunner.(agent.TaskCommandCloserWithCause)
	_, hasCloser := commandRunner.(agent.TaskCommandCloser)
	return task.AntiHoneypotEnabled || hasCauseAwareCloser || hasCloser || agent.IsDedicatedWorkerCommandRunner(commandRunner)
}

func stoppedTaskStatus(status string, requiresSandbox bool, released, runnerExists bool) string {
	if status == "stopped" && (runnerExists || (requiresSandbox && !released)) {
		return "stopping"
	}
	return status
}

func (s *Server) applyTaskRunnerLifecycle(dto *TaskDTO, task *Task, now time.Time) {
	s.applyTaskRunnerSnapshot(dto, task, now, nil)
}

func (s *Server) applyTaskRunnerSnapshot(dto *TaskDTO, task *Task, now time.Time, states map[int64]bool) {
	if s == nil || dto == nil || task == nil {
		return
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return
	}

	metric, _ := s.taskRunnerObservationAt(taskID, now)
	runnerExists := metric != nil
	requiresSandbox := taskRunnerReleaseExpected(task, s.workerCommandRunner)
	if dto.Status == "paused" || dto.Status == "sandbox_lifecycle_error" ||
		dto.Status == "stopping" || isTerminalStatus(dto.Status) {
		if states == nil && s.m != nil && s.m.PG() != nil {
			var queryErr error
			states, queryErr = s.m.PG().TaskSandboxRunnerReleases(context.Background(), taskID)
			if queryErr != nil {
				log.Printf("[tasks] runner lifecycle task=%s: %v", task.ID, queryErr)
			}
		}
		released, tracked := states[taskID]
		dto.RunnerReleased = released
		if !db.IsTaskStopState(dto.Status) {
			requiresSandbox = requiresSandbox || tracked
		}
	}
	if runnerExists {
		// A newer live Supervisor snapshot takes precedence over an older release marker.
		dto.RunnerReleased = false
	}
	dto.Status = stoppedTaskStatus(dto.Status, requiresSandbox, dto.RunnerReleased, runnerExists)
	dto.RunnerExists = runnerExists
	dto.RunnerReleasePending = isTerminalStatus(dto.Status) && (runnerExists || (requiresSandbox && !dto.RunnerReleased))
	frozen := taskRunnerFrozen(metric)
	// 生成任务状态和补全 DTO 之间可能收到更新的容器状态。
	if dto.Status == "paused" && runnerExists && !frozen {
		dto.Status = "sandbox_lifecycle_error"
	}
	dto.RunnerActive = metric != nil && !metric.PauseUnconfirmed && taskRunnerUnfrozen(dto.RunnerExists, frozen)
	dto.RunnerPaused = taskRunnerPaused(dto.Status, dto.RunnerExists, frozen, dto.SandboxError)
}

func terminalRunnerCause(status string) string {
	switch status {
	case "done":
		return runner.TaskDestructionCauseCompleted
	case "timeout":
		return runner.TaskDestructionCauseTimeout
	default:
		return runner.TaskDestructionCauseClosed
	}
}

func (e *Engine) releaseTerminalRunner(t *Task, id int64, cause string) {
	t.runnerReleaseMu.Lock()
	defer t.runnerReleaseMu.Unlock()
	status := t.lifecycleSnapshot().Status
	if !db.IsTerminal(status) || db.IsTaskStopState(status) || e.IsDeleting(t.ID) || terminalRunnerCause(status) != cause {
		return
	}
	if e.runnerTaskClose == nil && !t.AntiHoneypotEnabled {
		return
	}
	var releaseErr error
	if e.runnerTaskClose == nil {
		releaseErr = errors.New("Sandbox Supervisor 不可用")
	} else {
		releaseErr = e.runnerTaskClose(id, cause)
	}
	if releaseErr != nil {
		log.Printf("[runner] 任务 %d 释放未确认，将重试: %v", id, releaseErr)
	}
	if e.m != nil && e.m.pg != nil {
		ctx, cancel := context.WithTimeout(context.Background(), taskRunnerCloseTimeout)
		defer cancel()
		if err := e.m.pg.SetTaskSandboxRunnerReleasedContext(ctx, id, releaseErr == nil); err != nil {
			log.Printf("[runner] 任务 %d 释放状态保存失败: %v", id, err)
		}
	}
}

// Cleanup must keep retrying even when metrics collection is unavailable.
func (s *Server) retryTerminalRunnerReleases() {
	states, err := s.m.pg.TaskSandboxRunnerReleases(s.ctx, 0)
	if err != nil {
		if s.ctx.Err() == nil {
			log.Printf("[runner] 查询待释放任务失败: %v", err)
		}
		return
	}
	now := time.Now()
	for _, task := range s.m.List() {
		if s.ctx.Err() != nil {
			return
		}
		status := task.lifecycleSnapshot().Status
		if !db.IsTerminal(status) || db.IsTaskStopState(status) {
			continue
		}
		id, err := strconv.ParseInt(task.ID, 10, 64)
		if err != nil || id <= 0 {
			continue
		}
		released, tracked := states[id]
		if !s.taskRunnerExists(id, now) && (released || (!tracked && !taskRunnerReleaseExpected(task, s.workerCommandRunner))) {
			continue
		}
		if !s.engine.beginTaskOperation(task.ID) {
			continue
		}
		s.engine.releaseTerminalRunner(task, id, terminalRunnerCause(status))
		s.engine.decInflight(task.ID)
	}
}

func (s *Server) terminalRunnerReleaseLoop() {
	ticker := time.NewTicker(sandboxMetricsPollInterval)
	defer ticker.Stop()
	for {
		s.retryTerminalRunnerReleases()
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// closeTaskRunner releases a task-owned Runner synchronously so an operator can
// retry a failed explicit stop instead of assuming the execution boundary ended.
func (s *Server) closeTaskRunner(ctx context.Context, taskID int64, cause string) error {
	if s == nil || taskID <= 0 {
		return nil
	}
	if s.workerCommandRunner == nil {
		if s.taskRunnerExists(taskID, time.Now()) {
			return errors.New("Runner is active but the Sandbox Supervisor is unavailable")
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, taskRunnerCloseTimeout)
	defer cancel()
	if closer, ok := s.workerCommandRunner.(agent.TaskCommandCloserWithCause); ok {
		return closer.CloseTaskWithCause(ctx, taskID, cause)
	}
	if closer, ok := s.workerCommandRunner.(agent.TaskCommandCloser); ok {
		return closer.CloseTask(ctx, taskID)
	}
	if agent.IsDedicatedWorkerCommandRunner(s.workerCommandRunner) {
		return errors.New("dedicated Runner does not support sandbox release")
	}
	if s.taskRunnerExists(taskID, time.Now()) {
		return errors.New("Runner is active but the command runner has no sandbox release control")
	}
	return nil
}

// 蜜罐隔离任务从旧配置恢复时，不能把兼容 Runner 的空操作视为生命周期确认。
func (s *Server) requireDedicatedSandboxLifecycle(task *Task, state string) error {
	if task == nil || !task.AntiHoneypotEnabled || (s != nil && agent.IsDedicatedWorkerCommandRunner(s.workerCommandRunner)) {
		return nil
	}
	return fmt.Errorf("蜜罐对抗任务未配置专用 Worker Runner，无法确认沙箱已%s", state)
}

func (s *Server) closeTaskRunnerForTask(ctx context.Context, task *Task, taskID int64, cause string) error {
	if err := s.requireDedicatedSandboxLifecycle(task, "释放"); err != nil {
		return err
	}
	return s.closeTaskRunner(ctx, taskID, cause)
}

var errTaskRunnerRemoval = errors.New("无法确认沙箱释放，已取消操作，请检查执行环境后重试")

func (s *Server) prepareRunnerForDelete(ctx context.Context, id string, row *db.Task) error {
	if db.IsTerminal(row.Status) || db.IsTaskStopState(row.Status) {
		return s.releaseTaskBeforeRemoval(ctx, row)
	}
	task := &Task{ID: id, AntiHoneypotEnabled: row.AntiHoneypotEnabled, FirstRunAt: unixOrZero(row.FirstRunAt)}
	if !taskRunnerReleaseExpected(task, s.workerCommandRunner) &&
		s.engine.runnerTaskClose == nil && !s.taskRunnerExists(row.ID, time.Now()) {
		return nil
	}

	// 远端回收不能随删除事务回滚。即使控制面在两者之间重启，也不能重新启动任务。
	if !row.Paused || row.Queued {
		pauseCtx, cancel := context.WithTimeout(ctx, taskRunnerCloseTimeout)
		err := s.m.applyTaskPause(pauseCtx, id, true)
		cancel()
		if err != nil {
			log.Printf("[task-delete] task %s 持久化调度暂停失败: %v", id, err)
			return errors.New("无法保存任务暂停状态，已取消删除，未发起沙箱回收")
		}
	}
	if err := s.releaseTaskBeforeRemoval(ctx, row); err != nil {
		// 客户端可能已断开，仍要为可能存活的容器尝试一次有时限的冻结。
		freezeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), taskRunnerCloseTimeout)
		defer cancel()
		freezeErr := s.pauseTaskSandbox(freezeCtx, task)
		if current, ok := s.m.Task(id); ok {
			if freezeErr != nil {
				freezeErr = errors.New("沙箱释放和冻结均未确认，请重试暂停、停止或删除任务")
			}
			setTaskSandboxError(current, freezeErr)
		}
		return err
	}
	return nil
}

// 删除屏障仍有效时确认回收。归档记录和 API 只暴露可重试原因，避免写入控制器的通信细节。
func (s *Server) releaseTaskBeforeRemoval(ctx context.Context, row *db.Task) error {
	task := &Task{AntiHoneypotEnabled: row.AntiHoneypotEnabled}
	live := s.taskRunnerExists(row.ID, time.Now())
	if !taskRunnerReleaseExpected(task, s.workerCommandRunner) && !live {
		if s.engine.runnerTaskClose != nil {
			if err := s.engine.runnerTaskClose(row.ID, runner.TaskDestructionCauseDeleted); err != nil {
				return errTaskRunnerRemoval
			}
		}
		return nil
	}
	if !live && row.Status == "stopped" && !agent.IsDedicatedWorkerCommandRunner(s.workerCommandRunner) {
		released, err := s.m.pg.TaskSandboxRunnerReleased(row.ID)
		if err != nil {
			return errTaskRunnerRemoval
		}
		if released {
			return nil
		}
	}
	if err := s.closeTaskRunnerForTask(ctx, task, row.ID, runner.TaskDestructionCauseDeleted); err != nil {
		return errTaskRunnerRemoval
	}
	snapshot, err := s.refreshTaskRunnerSnapshot(ctx)
	if err != nil || snapshot.runner(row.ID) != nil {
		return errTaskRunnerRemoval
	}
	return nil
}

func (s *Server) pauseTaskRunner(ctx context.Context, taskID int64) error {
	if s == nil || taskID <= 0 {
		return nil
	}
	pauser, ok := s.workerCommandRunner.(agent.TaskCommandPauser)
	if !ok {
		if agent.IsDedicatedWorkerCommandRunner(s.workerCommandRunner) {
			return errors.New("dedicated Runner does not support sandbox pause")
		}
		if s.taskRunnerExists(taskID, time.Now()) {
			return errors.New("当前 Runner 缺少冻结控制，无法确认沙箱已冻结")
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, taskRunnerCloseTimeout)
	defer cancel()
	if err := pauser.PauseTask(ctx, taskID); err != nil {
		return fmt.Errorf("pause task sandbox: %w", err)
	}
	return nil
}

func (s *Server) pauseTaskSandbox(ctx context.Context, task *Task) error {
	return s.pauseTaskSandboxWithOrigin(ctx, task, false)
}

func (s *Server) pauseTaskSandboxWithOrigin(ctx context.Context, task *Task, startup bool) error {
	if task == nil {
		return nil
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if s != nil && err == nil && taskID > 0 {
		// The pause applies even without a Runner or when the freeze fails.
		s.pauseTaskReports(taskID)
		if task.lifecycleSnapshot().Paused && s.m != nil && s.m.pg != nil {
			defer s.deferInterruptedReports(taskID)
		}
	}
	// 未启用蜜罐识别与规避的任务不走沙箱 Runner（SetCommandRunner 只对启用任务生效）；
	// 即使部署配置了 dedicated runner，也不该把这些历史任务判成沙箱生命周期异常。
	if !task.AntiHoneypotEnabled {
		setTaskSandboxError(task, nil)
		return nil
	}
	if err := s.requireDedicatedSandboxLifecycle(task, "冻结"); err != nil {
		setTaskSandboxError(task, err)
		return err
	}
	if s == nil || (s.workerCommandRunner == nil && !s.taskRunnerExists(taskID, time.Now())) {
		setTaskSandboxError(task, nil)
		return nil
	}
	if err != nil || taskID <= 0 {
		err = fmt.Errorf("invalid task id for sandbox pause")
	} else {
		err = s.pauseTaskRunner(ctx, taskID)
	}
	if err == nil {
		err = s.confirmTaskRunnerPause(ctx, taskID, task)
	}
	// 缺少暂停控制能力是配置错误，看到冻结容器也不能替代控制能力。
	_, canPause := s.workerCommandRunner.(agent.TaskCommandPauser)
	recordTaskSandboxResult(task, err, startup && canPause)
	return err
}

func (s *Server) confirmTaskRunnerPause(ctx context.Context, taskID int64, task *Task) error {
	snapshot, err := s.refreshTaskRunnerSnapshot(ctx)
	if err != nil {
		return err
	}
	if snapshot == nil {
		if s.taskRunnerExists(taskID, time.Now()) ||
			(agent.IsDedicatedWorkerCommandRunner(s.workerCommandRunner) && task.lifecycleSnapshot().FirstRunAt > 0) {
			return errors.New("缺少沙箱状态采样，无法确认冻结")
		}
		return nil
	}
	metric := snapshot.runner(taskID)
	if metric != nil && !taskRunnerFrozen(metric) {
		return errors.New("沙箱仍在运行或冻结状态未确认")
	}
	return nil
}

func (s *Server) resumeTaskRunner(ctx context.Context, taskID int64) error {
	if s == nil || taskID <= 0 || s.workerCommandRunner == nil {
		return nil
	}
	resumer, ok := s.workerCommandRunner.(agent.TaskCommandResumer)
	if !ok {
		if agent.IsDedicatedWorkerCommandRunner(s.workerCommandRunner) {
			return errors.New("dedicated Runner does not support sandbox resume")
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, taskRunnerCloseTimeout)
	defer cancel()
	if err := resumer.ResumeTask(ctx, taskID); err != nil {
		return fmt.Errorf("resume task sandbox: %w", err)
	}
	return nil
}

func (s *Server) resumeTaskSandbox(ctx context.Context, task *Task) error {
	if task == nil {
		return nil
	}
	if !task.AntiHoneypotEnabled {
		setTaskSandboxError(task, nil)
		return nil
	}
	if err := s.requireDedicatedSandboxLifecycle(task, "恢复"); err != nil {
		setTaskSandboxError(task, err)
		return err
	}
	if s == nil || s.workerCommandRunner == nil {
		var err error
		if task.AntiHoneypotEnabled {
			err = errors.New("Sandbox Supervisor 不可用，无法确认沙箱已恢复")
		}
		setTaskSandboxError(task, err)
		return err
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil || taskID <= 0 {
		err = fmt.Errorf("invalid task id for sandbox resume")
	} else {
		err = s.resumeTaskRunner(ctx, taskID)
	}
	if err == nil {
		if _, refreshErr := s.refreshTaskRunnerSnapshot(ctx); refreshErr != nil {
			log.Printf("[sandbox] 恢复后刷新 Runner 状态失败: %v", refreshErr)
		}
	}
	setTaskSandboxError(task, err)
	return err
}

func (s *Server) refreshTaskRunnerSnapshot(parent context.Context) (*taskRunnerSnapshot, error) {
	provider, ok := s.workerCommandRunner.(agent.DedicatedWorkerRunnerMetrics)
	if !ok {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(parent, taskRunnerCloseTimeout)
	defer cancel()
	started := time.Now()
	metrics, err := provider.SandboxMetrics(ctx)
	if err != nil {
		return nil, errors.New("无法读取 Sandbox Supervisor 最新状态")
	}
	// 控制前缓存的记录无法证明本次操作生效。并发轮询取得的更新证据仍然有效。
	if !metrics.CollectedAt.Before(started) {
		s.observeTaskRunners(metrics, time.Now())
	}
	snapshot := s.taskRunnerSnapshotAt(time.Now())
	if snapshot == nil || snapshot.partial != nil || snapshot.metrics.CollectedAt.Before(started) {
		return nil, errors.New("缺少本次操作后的有效沙箱状态采样")
	}
	return snapshot, nil
}

func setTaskSandboxError(task *Task, err error) {
	recordTaskSandboxResult(task, err, false)
}

func recordTaskSandboxResult(task *Task, err error, startup bool) {
	if task == nil {
		return
	}
	task.updateLifecycle(func(state *taskLifecycleState) {
		// 后续控制操作即便报出相同错误，也不能被启动时的冻结复核覆盖。
		state.startupPauseFailedAt = time.Time{}
		state.SandboxError = ""
		if err != nil {
			state.SandboxError = err.Error()
			if startup {
				state.startupPauseFailedAt = time.Now()
			}
		}
	})
}

// 只复用定时采集的冻结证据，不重发暂停命令，也不重复中断报告或触发通知。
func (s *Server) checkStartupPauses(snapshot *taskRunnerSnapshot) {
	if snapshot == nil || snapshot.partial != nil || len(snapshot.active) == 0 ||
		snapshot.metrics.ActiveRunners != len(snapshot.active) || s.engine == nil {
		return
	}
	if !s.startupPauseBusy.CompareAndSwap(false, true) {
		return
	}
	if !s.goBackground(func() {
		defer s.startupPauseBusy.Store(false)
		for id, metric := range snapshot.active {
			if s.taskRunners.Load() != snapshot {
				return
			}
			if !taskRunnerFrozen(metric) {
				continue
			}
			task, ok := s.m.Task(strconv.FormatInt(id, 10))
			if !ok || task.lifecycleSnapshot().startupPauseFailedAt.IsZero() {
				continue
			}
			s.confirmStartupPause(task, snapshot)
		}
	}) {
		s.startupPauseBusy.Store(false)
	}
}

func (s *Server) confirmStartupPause(task *Task, snapshot *taskRunnerSnapshot) {
	// 控制操作优先，锁忙时等待下一轮采样。
	if !s.concMu.TryLock() {
		return
	}
	defer s.concMu.Unlock()
	current, ok := s.m.Task(task.ID)
	if !ok || current != task || s.engine.IsDeleting(task.ID) || !s.engine.IsPaused(task.ID) {
		return
	}
	task.updateLifecycle(func(state *taskLifecycleState) {
		if state.startupPauseFailedAt.IsZero() || state.SandboxError == "" ||
			(!state.Paused && !state.Queued) || isTerminalStatus(state.Status) || db.IsTaskStopState(state.Status) ||
			task.integrityInProgress.Load() > 0 || s.engine.integrityPausePending(task.ID) {
			return
		}
		// 排队等待期间可能收到缺项、更新或互相矛盾的采样，旧证据不能再用于清错。
		if !snapshot.metrics.CollectedAt.After(state.startupPauseFailedAt) || s.taskRunnerSnapshotAt(time.Now()) != snapshot {
			return
		}
		state.SandboxError = ""
		state.startupPauseFailedAt = time.Time{}
	})
}

func (s *Server) confirmIntegrityRunnerRelease(taskID int64) error {
	if s == nil || s.m == nil || s.m.PG() == nil || s.engine == nil || s.engine.runnerTaskClose == nil {
		return errors.New("Sandbox Supervisor 无法确认完整性告警后的 Runner 回收")
	}
	ctx, cancel := context.WithTimeout(context.Background(), taskRunnerCloseTimeout)
	defer cancel()
	if err := s.engine.runnerTaskClose(taskID, runner.TaskDestructionCauseHoneypotDetected); err != nil {
		return fmt.Errorf("回收完整性异常的 Runner 失败: %w", err)
	}
	if err := s.m.PG().SetTaskSandboxRunnerReleasedContext(ctx, taskID, true); err != nil {
		return err
	}
	if _, err := s.m.PG().AppendTaskSecurityEventContext(ctx, db.TaskSecurityEventInput{
		TaskID: taskID, Source: "worker_runner", EventType: "runner_integrity_released",
		Severity: "info", Detail: "classification=runner_cleanup_confirmed",
	}); err != nil {
		return fmt.Errorf("记录 Runner 完整性回收确认失败: %w", err)
	}
	return nil
}
