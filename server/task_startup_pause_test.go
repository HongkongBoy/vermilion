package server

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/runner"
)

// Count per task so unrelated tasks left in the shared test database cannot
// change the assertions for the two tasks created by this test.
type startupPauseRunner struct {
	*sampledTaskRunner
	mu      sync.Mutex
	pauses  map[int64]int
	resumes map[int64]int
	closes  map[int64]int
}

func bumpRunnerCount(counts *map[int64]int, id int64) {
	if *counts == nil {
		*counts = map[int64]int{}
	}
	(*counts)[id]++
}

func (r *startupPauseRunner) PauseTask(ctx context.Context, id int64) error {
	r.mu.Lock()
	bumpRunnerCount(&r.pauses, id)
	r.mu.Unlock()
	return r.sampledTaskRunner.PauseTask(ctx, id)
}

func (r *startupPauseRunner) ResumeTask(ctx context.Context, id int64) error {
	r.mu.Lock()
	bumpRunnerCount(&r.resumes, id)
	r.mu.Unlock()
	return r.sampledTaskRunner.ResumeTask(ctx, id)
}

func (r *startupPauseRunner) CloseTaskWithCause(ctx context.Context, id int64, cause string) error {
	r.mu.Lock()
	bumpRunnerCount(&r.closes, id)
	r.mu.Unlock()
	return r.sampledTaskRunner.CloseTaskWithCause(ctx, id, cause)
}

func (r *startupPauseRunner) count(counts map[int64]int, id int64) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return counts[id]
}

func TestStartupPauseRecoversFromSupervisorSnapshotPostgresIntegration(t *testing.T) {
	pg := openSandboxIntegrationDB(t)
	create := func(queued bool) int64 {
		t.Helper()
		row, err := pg.CreateTaskWithOptions("启动暂停恢复", "合成数据", db.TaskCreateOptions{AntiHoneypotEnabled: true})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := pg.DeleteTask(row.ID); err != nil {
				t.Error(err)
			}
		})
		if queued {
			err = pg.Enqueue(row.ID, "resume")
		} else {
			err = pg.SetPaused(row.ID, true)
		}
		if err != nil {
			t.Fatal(err)
		}
		return row.ID
	}
	pausedID, queuedID := create(false), create(true)
	before := time.Now().Add(-time.Second)
	unavailable := errors.New("synthetic supervisor unavailable")
	fake := &taskRunnerLifecycleFake{err: unavailable}
	var sample runner.SandboxMetrics
	var sampleErr error
	ctrl := &startupPauseRunner{sampledTaskRunner: &sampledTaskRunner{
		dedicatedTaskRunnerLifecycleFake: &dedicatedTaskRunnerLifecycleFake{fake},
		sample: func() (runner.SandboxMetrics, error) {
			return sample, sampleErr
		},
	}}
	m := &Manager{pg: pg, tasks: make(map[string]*Task)}
	ctx, cancel := context.WithCancel(t.Context())
	s := &Server{m: m, engine: NewEngine(m), ctx: ctx, cancel: cancel, workerCommandRunner: ctrl}
	defer s.Close()
	s.restoreTaskRuntimes()

	check := func(id int64, want string) {
		t.Helper()
		task, ok := m.Task(strconv.FormatInt(id, 10))
		if !ok {
			t.Fatalf("未加载任务 %d", id)
		}
		state := task.lifecycleSnapshot()
		if state.Paused != (id == pausedID) || state.Queued != (id == queuedID) || !s.engine.IsPaused(task.ID) {
			t.Fatalf("任务 %d 的暂停或排队状态发生变化", id)
		}
		if status := s.resolvedTaskStatus(task); status != want || (state.SandboxError != "") != (want == "sandbox_lifecycle_error") {
			t.Fatalf("任务 %d 状态 %q，期望 %q，错误 %q", id, status, want, state.SandboxError)
		}
		dto := taskDTO(task, want)
		s.applyTaskRunnerLifecycle(&dto, task, time.Now())
		if dto.RunnerPaused != (want == "paused") {
			t.Fatalf("任务 %d 状态 %s 的冻结标记不正确", id, want)
		}
	}
	const failed = "sandbox_lifecycle_error"
	check(pausedID, failed)
	check(queuedID, failed)
	if ctrl.count(ctrl.pauses, pausedID) != 1 || ctrl.count(ctrl.pauses, queuedID) != 1 {
		t.Fatalf("启动暂停次数 paused=%d queued=%d，期望各 1", ctrl.count(ctrl.pauses, pausedID), ctrl.count(ctrl.pauses, queuedID))
	}
	fake.err = nil
	frozen := runner.SandboxTaskMetric{TaskID: pausedID, CreatedAt: before.Add(-time.Minute), Paused: true}
	queued := frozen
	queued.TaskID = queuedID
	poll := func(at time.Time, active int, tasks ...runner.SandboxTaskMetric) {
		t.Helper()
		sample = runner.SandboxMetrics{CollectedAt: at, ActiveRunners: active, Tasks: tasks}
		s.collectSandboxMetrics()
		s.backgroundWG.Wait()
	}
	sampleErr = unavailable
	poll(time.Now(), 1, frozen)
	sampleErr = nil
	check(pausedID, failed)
	poll(before.Add(-2*sandboxMetricsPollInterval), 1, frozen)
	check(pausedID, failed)
	poll(before, 1, frozen)
	check(pausedID, failed)
	poll(time.Now().Add(time.Minute), 1, frozen)
	check(pausedID, failed)
	poll(time.Now(), 2, frozen)
	check(pausedID, failed)
	poll(time.Now(), 0)
	check(pausedID, failed)
	destroyed := frozen
	destroyed.DestroyedAt, destroyed.DestructionCause = &before, runner.TaskDestructionCauseStoppedByUser
	poll(time.Now(), 0, destroyed)
	check(pausedID, failed)
	uncertain := frozen
	uncertain.PauseUnconfirmed = true
	poll(time.Now(), 1, uncertain)
	check(pausedID, failed)
	running := frozen
	running.Paused = false
	poll(time.Now(), 2, running, queued)
	check(pausedID, failed)
	check(queuedID, "queued")
	poll(time.Now(), 2, frozen, queued)
	check(pausedID, "paused")
	check(queuedID, "queued")
	poll(time.Now(), 2, frozen, queued)
	if ctrl.count(ctrl.pauses, pausedID) != 1 || ctrl.count(ctrl.pauses, queuedID) != 1 ||
		ctrl.count(ctrl.resumes, pausedID) != 0 || ctrl.count(ctrl.resumes, queuedID) != 0 ||
		ctrl.count(ctrl.closes, pausedID) != 0 || ctrl.count(ctrl.closes, queuedID) != 0 {
		t.Fatal("后台确认不应重复下发暂停、恢复或释放命令")
	}
}

func TestStartupPauseDoesNotClearOtherLifecycleErrors(t *testing.T) {
	for _, tc := range []string{
		"running", "stopping", "stopped", "done", "deleting", "integrity", "pending_release",
		"manual_pause", "resume", "release", "removed", "unsupported",
	} {
		t.Run(tc, func(t *testing.T) {
			task := &Task{ID: "29", Status: "running", Paused: true, AntiHoneypotEnabled: true}
			m := &Manager{tasks: map[string]*Task{task.ID: task}}
			s := newAdmissionTestServer(t, m, nil)
			defer s.Close()
			ctrl := &sampledTaskRunner{
				dedicatedTaskRunnerLifecycleFake: &dedicatedTaskRunnerLifecycleFake{&taskRunnerLifecycleFake{}},
				sample: func() (runner.SandboxMetrics, error) {
					return runner.SandboxMetrics{}, errors.New("synthetic confirmation failure")
				},
			}
			s.workerCommandRunner = ctrl
			if tc == "unsupported" {
				s.workerCommandRunner = dedicatedRunnerWithoutCloser{}
			}
			s.engine.Pause(task.ID, context.Canceled)
			if err := s.pauseTaskSandboxWithOrigin(t.Context(), task, true); err == nil || s.resolvedTaskStatus(task) != "sandbox_lifecycle_error" {
				t.Fatal("控制成功但采样失败时仍须报告冻结异常")
			}
			switch tc {
			case "running":
				task.updateLifecycle(func(state *taskLifecycleState) { state.Paused = false })
				s.engine.paused.Delete(task.ID)
			case "stopping", "stopped", "done":
				task.updateLifecycle(func(state *taskLifecycleState) { state.Status = tc })
			case "deleting":
				s.engine.deleting.Store(task.ID, true)
			case "integrity":
				task.integrityInProgress.Store(1)
			case "pending_release":
				s.engine.pendingIntegrityPause.Store(task.ID, true)
			case "manual_pause":
				// 即使第二次失败的文字与启动时相同，也不能由启动复核清除。
				if err := s.pauseTaskSandbox(t.Context(), task); err == nil {
					t.Fatal("期望手动暂停确认失败")
				}
			case "resume":
				ctrl.err = errors.New("synthetic resume failure")
				if err := s.resumeTaskSandbox(t.Context(), task); err == nil {
					t.Fatal("期望恢复失败")
				}
			case "release":
				setTaskSandboxError(task, errTaskRunnerRemoval)
			case "removed":
				delete(m.tasks, task.ID)
			}
			before := task.lifecycleSnapshot()
			now := time.Now()
			s.observeTaskRunners(runner.SandboxMetrics{CollectedAt: now, ActiveRunners: 1,
				Tasks: []runner.SandboxTaskMetric{{TaskID: 29, Paused: true}}}, now)
			s.checkStartupPauses(s.taskRunnerSnapshotAt(now))
			s.backgroundWG.Wait()
			after := task.lifecycleSnapshot()
			if before.SandboxError == "" || after.SandboxError != before.SandboxError ||
				after.Status != before.Status || after.Paused != before.Paused || after.Queued != before.Queued {
				t.Fatal("启动复核覆盖了其他生命周期状态")
			}
		})
	}
}

func TestStartupPauseRechecksLatestEvidenceWithoutBlocking(t *testing.T) {
	task := &Task{ID: "29", Status: "running", Paused: true, AntiHoneypotEnabled: true}
	m := &Manager{tasks: map[string]*Task{task.ID: task}}
	s := newAdmissionTestServer(t, m, nil)
	defer s.Close()
	s.engine.Pause(task.ID, context.Canceled)
	recordTaskSandboxResult(task, context.DeadlineExceeded, true)
	now := time.Now()
	task.updateLifecycle(func(state *taskLifecycleState) {
		state.startupPauseFailedAt = now.Add(-time.Minute)
	})
	// 监控仍可使用 31 秒前的汇总，但该采样已不能证明容器仍冻结。
	frozen := runner.SandboxMetrics{CollectedAt: now.Add(-2*sandboxMetricsPollInterval - time.Second), ActiveRunners: 1,
		Tasks: []runner.SandboxTaskMetric{{TaskID: 29, Paused: true}}}
	if !s.observeTaskRunners(frozen, now) {
		t.Fatal("应能缓存过期的冻结证据用于监控")
	}
	s.checkStartupPauses(s.taskRunners.Load())
	s.backgroundWG.Wait()
	if task.lifecycleSnapshot().SandboxError == "" {
		t.Fatal("超过冻结证据有效期的采样不能清除启动异常")
	}
	frozen.CollectedAt = now
	s.observeTaskRunners(frozen, now)
	snapshot := s.taskRunnerSnapshotAt(now)

	// 把复核挂在任务查找上，采集方仍应可以接收更新的部分采样。
	m.mu.Lock()
	done := make(chan struct{})
	go func() {
		s.checkStartupPauses(snapshot)
		s.checkStartupPauses(snapshot)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		m.mu.Unlock()
		t.Fatal("后台复核阻塞了采集方")
	}
	newer := time.Now()
	s.observeTaskRunners(runner.SandboxMetrics{CollectedAt: newer, ActiveRunners: 1}, newer)
	m.mu.Unlock()
	s.backgroundWG.Wait()
	if s.resolvedTaskStatus(task) != "sandbox_lifecycle_error" {
		t.Fatal("已被部分采样覆盖的快照不能清除启动异常")
	}

	frozen.CollectedAt = time.Now()
	s.observeTaskRunners(frozen, frozen.CollectedAt)
	s.concMu.Lock()
	s.checkStartupPauses(s.taskRunnerSnapshotAt(time.Now()))
	s.backgroundWG.Wait()
	s.concMu.Unlock()
	if task.lifecycleSnapshot().SandboxError == "" {
		t.Fatal("并发控制期间应暂缓复核")
	}
	frozen.CollectedAt = time.Now()
	s.observeTaskRunners(frozen, frozen.CollectedAt)
	s.checkStartupPauses(s.taskRunnerSnapshotAt(time.Now()))
	s.backgroundWG.Wait()
	if s.resolvedTaskStatus(task) != "paused" {
		t.Fatal("下次完整采样应恢复冻结标记")
	}
}
