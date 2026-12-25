package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/wpsec/ARTEX-local/agent"
	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/runner"
)

func TestTaskRunnerExistsUsesLatestSupervisorSnapshot(t *testing.T) {
	t.Parallel()
	s := &Server{}
	now := time.Now()
	if s.taskRunnerExists(29, now) {
		t.Fatal("Supervisor 未返回快照时无法确认 Runner 存在")
	}
	s.observeTaskRunners(runner.SandboxMetrics{CollectedAt: now, Tasks: []runner.SandboxTaskMetric{
		{TaskID: 29},
		{TaskID: 30, DestroyedAt: &now},
		{TaskID: 31, Paused: true},
	}}, now)
	if !s.taskRunnerExists(29, now) || s.taskRunnerExists(30, now) || !s.taskRunnerExists(31, now) || s.taskRunnerExists(32, now) {
		t.Fatal("只有 Supervisor 仍在管理的任务 Runner 可以释放")
	}
	current := s.taskRunnerSnapshotAt(now)
	if !taskRunnerFrozen(current.runner(31)) || taskRunnerFrozen(current.runner(29)) || taskRunnerFrozen(current.runner(30)) {
		t.Fatal("只有 Supervisor 确认已冻结的活动容器才标记为沙箱已冻结")
	}
	if s.taskRunnerExists(29, now.Add(3*sandboxMetricsPollInterval)) {
		t.Fatal("过期快照无法确认 Runner 仍然存在")
	}
	if taskRunnerFrozen(s.taskRunnerSnapshotAt(now.Add(3 * sandboxMetricsPollInterval)).runner(31)) {
		t.Fatal("过期快照无法确认沙箱仍处于冻结状态")
	}
	s.observeTaskRunners(runner.SandboxMetrics{CollectedAt: now.Add(time.Second)}, now.Add(time.Second))
	if s.taskRunnerExists(29, now.Add(time.Second)) {
		t.Fatal("Supervisor 返回空快照后应移除旧 Runner 状态")
	}
}

func TestTaskRunnerFreezeEvidenceUsesCollectionTime(t *testing.T) {
	t.Parallel()
	now := time.Now()
	task := &Task{ID: "29", Status: "running", Paused: true, AntiHoneypotEnabled: true, FirstRunAt: now.Unix()}
	frozen := runner.SandboxMetrics{Tasks: []runner.SandboxTaskMetric{{TaskID: 29, Paused: true}}}
	for _, collected := range []time.Time{{}, now.Add(-3 * sandboxMetricsPollInterval), now.Add(time.Minute)} {
		s := &Server{engine: NewEngine(nil)}
		frozen.CollectedAt = collected
		s.observeTaskRunners(frozen, now)
		if taskRunnerFrozen(s.taskRunnerSnapshotAt(now).runner(29)) || s.resolvedTaskStatus(task) != "sandbox_lifecycle_error" {
			t.Errorf("不能用无效采样时间 %v 确认冻结", collected)
		}
	}

	s := &Server{engine: NewEngine(nil)}
	s.observeTaskRunners(runner.SandboxMetrics{CollectedAt: now, Tasks: []runner.SandboxTaskMetric{{TaskID: 29}}}, now)
	frozen.CollectedAt = now.Add(-time.Second)
	s.observeTaskRunners(frozen, now)
	if taskRunnerFrozen(s.taskRunnerSnapshotAt(now).runner(29)) || s.resolvedTaskStatus(task) != "sandbox_lifecycle_error" {
		t.Fatal("迟到的冻结确认覆盖了较新的活动状态")
	}
}

func TestTaskRunnerConcurrentSamplesKeepLatest(t *testing.T) {
	t.Parallel()
	s := &Server{}
	now := time.Now()
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.observeTaskRunners(runner.SandboxMetrics{
				CollectedAt: now.Add(-time.Duration(i) * time.Millisecond),
				Tasks:       []runner.SandboxTaskMetric{{TaskID: 29, Paused: i > 0}},
			}, now)
		}()
	}
	wg.Wait()
	latest, ok := s.latestSandboxMetrics()
	if !ok || !latest.CollectedAt.Equal(now) || latest.Tasks[0].Paused || !s.taskRunnerExists(29, now) {
		t.Fatal("多个刷新请求完成后应保留采样时间最新的状态")
	}
}

func TestTaskRunnerPartialOverviewCannotConfirmRelease(t *testing.T) {
	s := &Server{}
	now := time.Now()
	before := now.Add(-10 * time.Second)
	if !s.observeTaskRunners(runner.SandboxMetrics{
		CollectedAt: before, ActiveRunners: 1, Tasks: []runner.SandboxTaskMetric{{TaskID: 29}},
	}, now) {
		t.Fatal("完整采样应可用")
	}
	if s.observeTaskRunners(runner.SandboxMetrics{
		CollectedAt: now, ActiveRunners: 2, Tasks: []runner.SandboxTaskMetric{{TaskID: 30}},
	}, now) {
		t.Fatal("汇总数据不能作为完整的生命周期采样")
	}
	if metrics, ok := s.latestSandboxMetrics(); !ok || metrics.ActiveRunners != 2 || !metrics.CollectedAt.Equal(now) {
		t.Fatal("设置页应显示最新汇总")
	}
	if !s.taskRunnerExists(29, now) || s.taskRunnerExists(29, before.Add(2*sandboxMetricsPollInterval+time.Second)) {
		t.Fatal("缺失明细不能清除旧容器或刷新旧采样时间")
	}
	if s.observeTaskRunners(runner.SandboxMetrics{CollectedAt: now.Add(-time.Second)}, now) {
		t.Fatal("迟到的采样不能覆盖较新的汇总")
	}
	after := now.Add(time.Second)
	if !s.observeTaskRunners(runner.SandboxMetrics{CollectedAt: after}, after) || s.taskRunnerExists(29, after) {
		t.Fatal("后续完整采样应能更新任务状态")
	}
}

func TestTaskRunnerPartialLiveEvidenceOverridesRelease(t *testing.T) {
	for _, tc := range []struct {
		name string
		age  time.Duration
	}{
		{"first_sample", 0},
		{"previously_released", time.Second},
		{"expired_snapshot", 2*sandboxMetricsPollInterval + time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Server{engine: NewEngine(nil)}
			now := time.Now()
			if tc.age > 0 {
				before := now.Add(-tc.age)
				s.observeTaskRunners(runner.SandboxMetrics{CollectedAt: before,
					Tasks: []runner.SandboxTaskMetric{{TaskID: 29, DestroyedAt: &before}}}, now)
			}
			if s.observeTaskRunners(runner.SandboxMetrics{CollectedAt: now, ActiveRunners: 2,
				Tasks: []runner.SandboxTaskMetric{{TaskID: 29, Paused: true}}}, now) {
				t.Fatal("不完整采样不能确认本次控制操作")
			}
			task := &Task{ID: "29", Status: "stopped", AntiHoneypotEnabled: true}
			dto := TaskDTO{Status: "stopped", RunnerReleased: true}
			s.applyTaskRunnerLifecycle(&dto, task, now)
			if dto.Status != "stopping" || dto.RunnerReleased || !dto.RunnerExists || dto.RunnerActive || dto.RunnerPaused {
				t.Errorf("新出现的容器只能确认存在，status=%s released=%t exists=%t", dto.Status, dto.RunnerReleased, dto.RunnerExists)
			}
			if s.closeTaskRunner(t.Context(), 29, runner.TaskDestructionCauseStoppedByUser) == nil {
				t.Error("缺少回收控制时不能确认已释放")
			}
			if s.pauseTaskRunner(t.Context(), 29) == nil {
				t.Error("缺少冻结控制时不能确认已冻结")
			}
			if err := s.releaseTaskBeforeRemoval(t.Context(), &db.Task{ID: 29, Status: "stopped"}); !errors.Is(err, errTaskRunnerRemoval) {
				t.Error("未确认释放时不能继续归档或删除")
			}
			if status := s.resolvedTaskStatus(&Task{ID: "29", Status: "running", Paused: true}); status != "sandbox_lifecycle_error" {
				t.Errorf("不完整采样不足以确认冻结，status=%s", status)
			}
		})
	}
}

func TestTaskRunnerPartialEvidenceExpiresPerTask(t *testing.T) {
	s := &Server{}
	now := time.Now()
	later := now.Add(sandboxMetricsPollInterval)
	for id, at := range []time.Time{now, later} {
		s.observeTaskRunners(runner.SandboxMetrics{CollectedAt: at, ActiveRunners: 2,
			Tasks: []runner.SandboxTaskMetric{{TaskID: int64(29 + id)}}}, at)
	}
	if !s.taskRunnerExists(29, later) || !s.taskRunnerExists(30, later) {
		t.Fatal("缺项不能清除另一任务的存活证据")
	}
	after := now.Add(2*sandboxMetricsPollInterval + time.Second)
	if s.taskRunnerExists(29, after) || !s.taskRunnerExists(30, after) {
		t.Fatal("每个任务的存活证据应从该任务最后一次出现时独立计时")
	}
	s.observeTaskRunners(runner.SandboxMetrics{CollectedAt: after}, after)
	if s.taskRunnerExists(30, after) {
		t.Fatal("更新的完整采样应清除旧存活证据")
	}
}

func TestTaskRunnerPartialLiveEvidenceCannotExtendFreeze(t *testing.T) {
	s := &Server{}
	now := time.Now()
	sample := runner.SandboxMetrics{CollectedAt: now, ActiveRunners: 1,
		Tasks: []runner.SandboxTaskMetric{{TaskID: 29, Paused: true}}}
	s.observeTaskRunners(sample, now)
	sample.CollectedAt = now.Add(sandboxMetricsPollInterval)
	sample.ActiveRunners = 2
	s.observeTaskRunners(sample, sample.CollectedAt)
	if metric, ok := s.taskRunnerObservationAt(29, sample.CollectedAt); !ok || !taskRunnerFrozen(metric) {
		t.Fatal("一致的明细应保留有效期内的原冻结确认")
	}
	after := now.Add(2*sandboxMetricsPollInterval + time.Second)
	if metric, ok := s.taskRunnerObservationAt(29, after); ok || metric == nil || !metric.PauseUnconfirmed || taskRunnerFrozen(metric) {
		t.Fatal("旧冻结确认过期后只能证明容器存在")
	}
}

func TestTaskRunnerPartialContradictionRevokesActive(t *testing.T) {
	for _, observed := range []runner.SandboxTaskMetric{
		{TaskID: 29, Paused: true},
		{TaskID: 29, PauseUnconfirmed: true},
	} {
		s := &Server{}
		now := time.Now()
		s.observeTaskRunners(runner.SandboxMetrics{CollectedAt: now.Add(-time.Second), ActiveRunners: 1,
			Tasks: []runner.SandboxTaskMetric{{TaskID: 29}}}, now)
		s.observeTaskRunners(runner.SandboxMetrics{CollectedAt: now, ActiveRunners: 2,
			Tasks: []runner.SandboxTaskMetric{observed}}, now)
		dto := TaskDTO{Status: "paused"}
		s.applyTaskRunnerLifecycle(&dto, &Task{ID: "29"}, now)
		if !dto.RunnerExists || dto.RunnerActive || dto.RunnerPaused || dto.Status != "sandbox_lifecycle_error" {
			t.Errorf("最新明细与旧运行状态冲突，只能确认容器存在，unconfirmed=%t active=%t", observed.PauseUnconfirmed, dto.RunnerActive)
		}
	}
}

func TestTaskRunnerPartialContradictionRevokesFreeze(t *testing.T) {
	for _, unconfirmed := range []bool{false, true} {
		t.Run(fmt.Sprintf("unconfirmed=%t", unconfirmed), func(t *testing.T) {
			s := &Server{engine: NewEngine(nil)}
			task := &Task{ID: "29", Status: "running", Paused: true, AntiHoneypotEnabled: true}
			now := time.Now()
			frozen := runner.SandboxMetrics{CollectedAt: now.Add(-3 * time.Second), ActiveRunners: 1,
				Tasks: []runner.SandboxTaskMetric{{TaskID: 29, Paused: true}}}
			s.observeTaskRunners(frozen, now)
			previous := s.taskRunnerSnapshotAt(now)
			s.observeTaskRunners(runner.SandboxMetrics{CollectedAt: now.Add(-2 * time.Second), ActiveRunners: 2,
				Tasks: []runner.SandboxTaskMetric{{TaskID: 29, PauseUnconfirmed: unconfirmed}}}, now)
			for range 2 {
				dto := TaskDTO{Status: s.resolvedTaskStatus(task)}
				s.applyTaskRunnerLifecycle(&dto, task, now)
				if dto.Status != "sandbox_lifecycle_error" || dto.RunnerPaused || dto.RunnerReleased || !dto.RunnerExists {
					t.Fatalf("新明细与旧冻结状态冲突，不能继续显示已冻结，status=%s frozen=%t", dto.Status, dto.RunnerPaused)
				}
				s.observeTaskRunners(runner.SandboxMetrics{CollectedAt: now.Add(-time.Second), ActiveRunners: 1}, now)
			}
			if !taskRunnerFrozen(previous.runner(29)) {
				t.Fatal("不得修改其他读取者已持有的旧快照")
			}
			frozen.CollectedAt = now
			s.observeTaskRunners(frozen, now)
			if s.resolvedTaskStatus(task) != "paused" || !taskRunnerFrozen(s.taskRunnerSnapshotAt(now).runner(29)) {
				t.Fatal("新的完整证据应能重新确认冻结")
			}
		})
	}
}

func TestTaskRunnerUnconfirmedPauseIsNeitherActiveNorFrozen(t *testing.T) {
	t.Parallel()
	s := &Server{engine: NewEngine(nil)}
	now := time.Now()
	task := &Task{ID: "29", Status: "running", Paused: true}
	s.observeTaskRunners(runner.SandboxMetrics{CollectedAt: now, Tasks: []runner.SandboxTaskMetric{
		{TaskID: 29, PauseUnconfirmed: true},
		{TaskID: 30, Paused: true},
	}}, now)
	dto := TaskDTO{Status: s.resolvedTaskStatus(task)}
	s.applyTaskRunnerLifecycle(&dto, task, now)
	if dto.Status != "sandbox_lifecycle_error" || !dto.RunnerExists || dto.RunnerActive || dto.RunnerPaused || !taskRunnerFrozen(s.taskRunnerSnapshotAt(now).runner(30)) {
		t.Fatalf("无法确认冻结时应保留任务边界和其他任务的采样结果: %+v", dto)
	}
	dto = TaskDTO{Status: "paused"}
	s.applyTaskRunnerLifecycle(&dto, task, now)
	if dto.Status != "sandbox_lifecycle_error" {
		t.Fatal("生成任务详情时更新的异常证据应覆盖旧暂停状态")
	}
}

func TestTaskRunnerUnfrozenDistinguishesFrozenSandbox(t *testing.T) {
	for _, tt := range []struct {
		name   string
		exists bool
		frozen bool
		want   bool
	}{
		{name: "running sandbox", exists: true, want: true},
		{name: "frozen sandbox remains allocated", exists: true, frozen: true, want: false},
		{name: "closed sandbox", want: false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := taskRunnerUnfrozen(tt.exists, tt.frozen); got != tt.want {
				t.Fatalf("taskRunnerUnfrozen() = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestTaskRunnerPausedRequiresConfirmedLiveSandbox(t *testing.T) {
	tests := []struct {
		name       string
		status     string
		exists     bool
		frozen     bool
		sandboxErr string
		want       bool
	}{
		{name: "paused sandbox is frozen and allocated", status: "paused", exists: true, frozen: true, want: true},
		{name: "paused sandbox is still executing", status: "paused", exists: true, want: false},
		{name: "no sandbox allocated", status: "paused", want: false},
		{name: "freeze failed", status: "paused", exists: true, frozen: true, sandboxErr: "pause failed", want: false},
		{name: "running task", status: "running", exists: true, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := taskRunnerPaused(tt.status, tt.exists, tt.frozen, tt.sandboxErr); got != tt.want {
				t.Fatalf("taskRunnerPaused() = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestStoppedTaskStatusKeepsUnreleasedSandboxRetryable(t *testing.T) {
	for _, tt := range []struct {
		name            string
		status          string
		requiresSandbox bool
		released        bool
		runnerExists    bool
		want            string
	}{
		{name: "legacy isolated sandbox has no release confirmation", status: "stopped", requiresSandbox: true, want: "stopping"},
		{name: "isolated sandbox release is confirmed", status: "stopped", requiresSandbox: true, released: true, want: "stopped"},
		{name: "live Runner overrides stale release marker", status: "stopped", released: true, runnerExists: true, want: "stopping"},
		{name: "task without sandbox remains stopped", status: "stopped", want: "stopped"},
		{name: "non-stopped lifecycle is unchanged", status: "stopping", requiresSandbox: true, want: "stopping"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := stoppedTaskStatus(tt.status, tt.requiresSandbox, tt.released, tt.runnerExists); got != tt.want {
				t.Fatalf("stoppedTaskStatus() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestApplyTaskRunnerLifecycleExposesStoppedSandboxReleaseRetry(t *testing.T) {
	s := &Server{workerCommandRunner: dedicatedRunnerWithoutCloser{}}
	task := &Task{ID: "29", AntiHoneypotEnabled: true}
	now := time.Now()

	dto := TaskDTO{Status: "stopped"}
	s.applyTaskRunnerLifecycle(&dto, task, now)
	if dto.Status != "stopping" || dto.RunnerExists {
		t.Fatalf("unconfirmed stopped sandbox DTO=%+v, want stopping with explicit retry", dto)
	}

	s.observeTaskRunners(runner.SandboxMetrics{CollectedAt: now, Tasks: []runner.SandboxTaskMetric{{TaskID: 29}}}, now)
	dto = TaskDTO{Status: "stopped", RunnerReleased: true}
	s.applyTaskRunnerLifecycle(&dto, task, now)
	if dto.Status != "stopping" || !dto.RunnerExists || dto.RunnerReleased {
		t.Fatalf("live stopped Runner DTO=%+v, want stopping and unreleased Runner", dto)
	}
}

func TestListTasksReflectsSupervisorSandboxState(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	previousAntiHoneypotEnabled := m.AntiHoneypotEnabled()
	if err := m.PG().SetBool(settingAntiHoneypotEnabled, true); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := m.PG().SetBool(settingAntiHoneypotEnabled, previousAntiHoneypotEnabled); err != nil {
			t.Errorf("恢复系统蜜罐策略失败：%v", err)
		}
	}()

	enabled := true
	task, err := m.CreateTaskWithOptions("沙箱状态 API 验证", "合成任务", db.TaskCreateOptions{
		AntiHoneypotEnabledOverride: &enabled,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := m.DeleteTask(task.ID, DeleteTaskOptions{}); err != nil {
			t.Errorf("清理合成任务失败：%v", err)
		}
	}()
	if err := m.ApplyTaskPause(task.ID); err != nil {
		t.Fatal(err)
	}

	s := newAdmissionTestServer(t, m, nil)
	s.workerCommandRunner = &dedicatedTaskRunnerLifecycleFake{taskRunnerLifecycleFake: &taskRunnerLifecycleFake{}}
	taskID := mustTaskID(t, task.ID)
	readTask := func() TaskDTO {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
		response := httptest.NewRecorder()
		s.listTasks(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("读取任务列表失败：HTTP %d，%s", response.Code, response.Body.String())
		}
		var payload struct {
			Tasks []TaskDTO `json:"tasks"`
		}
		if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
			t.Fatal(err)
		}
		for _, item := range payload.Tasks {
			if item.ID == task.ID {
				return item
			}
		}
		t.Fatalf("任务列表未返回任务 #%s", task.ID)
		return TaskDTO{}
	}

	s.observeTaskRunners(runner.SandboxMetrics{CollectedAt: time.Now(), Tasks: []runner.SandboxTaskMetric{{TaskID: taskID, Paused: true}}}, time.Now())
	frozen := readTask()
	if frozen.Status != "paused" || !frozen.RunnerExists || frozen.RunnerActive || !frozen.RunnerPaused {
		t.Fatalf("冻结 Runner 的任务 API 状态不符：%+v", frozen)
	}

	s.observeTaskRunners(runner.SandboxMetrics{CollectedAt: time.Now(), Tasks: []runner.SandboxTaskMetric{{TaskID: taskID}}}, time.Now())
	active := readTask()
	if active.Status != "sandbox_lifecycle_error" || !active.RunnerExists || !active.RunnerActive || active.RunnerPaused {
		t.Fatalf("仍活动的 Runner 不应显示为已暂停：%+v", active)
	}
}

func TestTaskRunnerReleaseExpectedRecognizesIsolationAndLifecycleControllers(t *testing.T) {
	for _, tt := range []struct {
		name   string
		task   *Task
		runner agent.WorkerCommandRunner
		want   bool
	}{
		{name: "isolated task requires a closer even when missing", task: &Task{AntiHoneypotEnabled: true}, want: true},
		{name: "legacy task without a lifecycle controller", task: &Task{}, runner: agent.DirectWorkerCommandRunner{}, want: false},
		{name: "lifecycle controller requires release", task: &Task{}, runner: &taskRunnerLifecycleFake{}, want: true},
		{name: "dedicated runner requires release", task: &Task{}, runner: dedicatedRunnerWithoutCloser{}, want: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := taskRunnerReleaseExpected(tt.task, tt.runner); got != tt.want {
				t.Fatalf("taskRunnerReleaseExpected() = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestResolvedTaskStatusDoesNotCallUnfrozenRunnerPaused(t *testing.T) {
	t.Parallel()
	s := &Server{engine: NewEngine(nil)}
	task := &Task{ID: "29", Status: "running", Paused: true}
	now := time.Now()
	s.observeTaskRunners(runner.SandboxMetrics{CollectedAt: now, Tasks: []runner.SandboxTaskMetric{{TaskID: 29}}}, now)
	if got := s.resolvedTaskStatus(task); got != "sandbox_lifecycle_error" {
		t.Fatalf("unfrozen active Runner status=%q, want sandbox_lifecycle_error", got)
	}

	s.observeTaskRunners(runner.SandboxMetrics{CollectedAt: time.Now(), Tasks: []runner.SandboxTaskMetric{{TaskID: 29, Paused: true}}}, time.Now())
	if got := s.resolvedTaskStatus(task); got != "paused" {
		t.Fatalf("confirmed frozen Runner status=%q, want paused", got)
	}

	setTaskSandboxError(task, errors.New("pause failed"))
	if got := s.resolvedTaskStatus(task); got != "sandbox_lifecycle_error" {
		t.Fatalf("failed pause status=%q, want sandbox_lifecycle_error", got)
	}
}

func TestResolvedStartedSandboxTaskRequiresFreshRunnerSnapshotToShowPaused(t *testing.T) {
	t.Parallel()
	s := &Server{engine: NewEngine(nil)}
	task := &Task{ID: "30", Status: "paused", Paused: true, AntiHoneypotEnabled: true, FirstRunAt: time.Now().Unix()}
	if got := s.resolvedTaskStatus(task); got != "sandbox_lifecycle_error" {
		t.Fatalf("missing Runner snapshot status=%q, want sandbox_lifecycle_error", got)
	}

	now := time.Now()
	s.observeTaskRunners(runner.SandboxMetrics{CollectedAt: now}, now)
	if got := s.resolvedTaskStatus(task); got != "paused" {
		t.Fatalf("fresh snapshot without a live Runner status=%q, want paused", got)
	}

	stale := now.Add(-3 * sandboxMetricsPollInterval)
	s.taskRunners.Store(nil)
	s.observeTaskRunners(runner.SandboxMetrics{CollectedAt: stale}, stale)
	if got := s.resolvedTaskStatus(task); got != "sandbox_lifecycle_error" {
		t.Fatalf("stale Runner snapshot status=%q, want sandbox_lifecycle_error", got)
	}

	unstarted := &Task{ID: "31", Status: "created", Paused: true, AntiHoneypotEnabled: true}
	s.taskRunners.Store(nil)
	if got := s.resolvedTaskStatus(unstarted); got != "paused" {
		t.Fatalf("unstarted task status=%q, want paused", got)
	}
}

type taskRunnerLifecycleFake struct {
	agent.DirectWorkerCommandRunner
	closedTaskID  int64
	pausedTaskID  int64
	resumedTaskID int64
	cause         string
	err           error
	onClose       func()
}

type dedicatedRunnerWithoutCloser struct {
	agent.DirectWorkerCommandRunner
}

type dedicatedTaskRunnerLifecycleFake struct {
	*taskRunnerLifecycleFake
}

func (*dedicatedTaskRunnerLifecycleFake) UsesDedicatedWorkerRunner() bool { return true }

type sampledTaskRunner struct {
	*dedicatedTaskRunnerLifecycleFake
	sample func() (runner.SandboxMetrics, error)
}

func (r *sampledTaskRunner) SandboxMetrics(context.Context) (runner.SandboxMetrics, error) {
	return r.sample()
}

func TestTaskRunnerPauseRequiresFreshConfirmation(t *testing.T) {
	for _, isolated := range []bool{false, true} {
		for _, tc := range []struct {
			name       string
			metric     runner.SandboxTaskMetric
			offset     time.Duration
			err        error
			controlErr error
		}{
			{name: "running"},
			{name: "unconfirmed", metric: runner.SandboxTaskMetric{Paused: true, PauseUnconfirmed: true}},
			{name: "old", metric: runner.SandboxTaskMetric{Paused: true}, offset: -time.Second},
			{name: "future", metric: runner.SandboxTaskMetric{Paused: true}, offset: time.Minute},
			{name: "unavailable", err: errors.New("synthetic transport error")},
			{name: "control_timeout", controlErr: context.DeadlineExceeded},
		} {
			t.Run(fmt.Sprintf("isolated=%t/%s", isolated, tc.name), func(t *testing.T) {
				task := &Task{ID: "29", Status: "running", FirstRunAt: time.Now().Unix(), Paused: true, AntiHoneypotEnabled: isolated}
				m := &Manager{tasks: map[string]*Task{task.ID: task}}
				ctrl := &sampledTaskRunner{dedicatedTaskRunnerLifecycleFake: &dedicatedTaskRunnerLifecycleFake{&taskRunnerLifecycleFake{}}}
				ctrl.err = tc.controlErr
				s := &Server{m: m, engine: NewEngine(m), ctx: t.Context(), workerCommandRunner: ctrl, closing: true}
				frozen := runner.SandboxTaskMetric{TaskID: 29, Paused: true}
				before := time.Now().Add(-2 * time.Second)
				s.observeTaskRunners(runner.SandboxMetrics{CollectedAt: before, Tasks: []runner.SandboxTaskMetric{frozen}}, before)
				ctrl.sample = func() (runner.SandboxMetrics, error) {
					metric := tc.metric
					metric.TaskID = 29
					return runner.SandboxMetrics{CollectedAt: time.Now().Add(tc.offset), ActiveRunners: 1, Tasks: []runner.SandboxTaskMetric{metric}}, tc.err
				}
				out, err := s.applyTaskControl(task, "pause")
				if err == nil || out.Paused || out.Status != "sandbox_lifecycle_error" || !s.engine.IsPaused(task.ID) || task.lifecycleSnapshot().SandboxError == "" {
					t.Fatalf("缺少本次冻结确认时必须保留调度暂停并报告异常，响应=%+v err=%v", out, err)
				}
				dto := TaskDTO{Status: s.resolvedTaskStatus(task), SandboxError: task.lifecycleSnapshot().SandboxError}
				s.applyTaskRunnerLifecycle(&dto, task, time.Now())
				if dto.Status != "sandbox_lifecycle_error" || dto.RunnerPaused {
					t.Fatal("暂停失败时不能凭之前的采样显示沙箱已冻结")
				}
				ctrl.err = nil
				ctrl.sample = func() (runner.SandboxMetrics, error) {
					return runner.SandboxMetrics{CollectedAt: time.Now(), ActiveRunners: 1, Tasks: []runner.SandboxTaskMetric{frozen}}, nil
				}
				out, err = s.applyTaskControl(task, "pause")
				dto = TaskDTO{Status: s.resolvedTaskStatus(task)}
				s.applyTaskRunnerLifecycle(&dto, task, time.Now())
				if err != nil || !out.Paused || out.Status != "paused" || !dto.RunnerPaused || task.lifecycleSnapshot().SandboxError != "" {
					t.Fatalf("重新确认冻结后应清除异常，响应=%+v err=%v", out, err)
				}
			})
		}
	}
}

func TestTaskRunnerPauseWithoutContainerOrControl(t *testing.T) {
	task := &Task{ID: "29", Paused: true}
	s := &Server{engine: NewEngine(nil)}
	if err := s.pauseTaskSandbox(t.Context(), task); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	s.observeTaskRunners(runner.SandboxMetrics{CollectedAt: now, Tasks: []runner.SandboxTaskMetric{{TaskID: 29}}}, now)
	if err := s.pauseTaskSandbox(t.Context(), task); err == nil {
		t.Fatal("已知存在容器时缺少控制器应返回错误")
	}
	s.workerCommandRunner = &sampledTaskRunner{
		dedicatedTaskRunnerLifecycleFake: &dedicatedTaskRunnerLifecycleFake{&taskRunnerLifecycleFake{}},
		sample:                           func() (runner.SandboxMetrics, error) { return runner.SandboxMetrics{CollectedAt: time.Now()}, nil },
	}
	if err := s.pauseTaskSandbox(t.Context(), task); err != nil {
		t.Fatal(err)
	}
	dto := TaskDTO{Status: s.resolvedTaskStatus(task)}
	s.applyTaskRunnerLifecycle(&dto, task, time.Now())
	if dto.Status != "paused" || dto.RunnerPaused || dto.RunnerExists {
		t.Fatal("无容器的任务允许暂停调度，不能声称已冻结容器")
	}
}

func TestTaskRunnerRemovalChecksPostCloseSample(t *testing.T) {
	row := &db.Task{ID: 29, AntiHoneypotEnabled: true}
	s := &Server{engine: NewEngine(nil)}
	if err := s.releaseTaskBeforeRemoval(t.Context(), row); !errors.Is(err, errTaskRunnerRemoval) {
		t.Fatal("未配置专用控制器时不应确认隔离任务已回收")
	}
	ctrl := &sampledTaskRunner{dedicatedTaskRunnerLifecycleFake: &dedicatedTaskRunnerLifecycleFake{&taskRunnerLifecycleFake{}}}
	s.workerCommandRunner = ctrl
	for _, tc := range []struct {
		name   string
		sample runner.SandboxMetrics
		err    error
	}{
		{name: "still-live", sample: runner.SandboxMetrics{ActiveRunners: 1, Tasks: []runner.SandboxTaskMetric{{TaskID: row.ID, Paused: true}}}},
		{name: "incomplete", sample: runner.SandboxMetrics{ActiveRunners: 1}},
		{name: "duplicate", sample: runner.SandboxMetrics{Tasks: []runner.SandboxTaskMetric{{TaskID: 30}, {TaskID: 30}}}},
		{name: "old", sample: runner.SandboxMetrics{CollectedAt: time.Now().Add(-time.Second)}},
		{name: "unavailable", err: errors.New("synthetic transport error")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctrl.sample = func() (runner.SandboxMetrics, error) {
				sample := tc.sample
				if sample.CollectedAt.IsZero() {
					sample.CollectedAt = time.Now()
				}
				return sample, tc.err
			}
			if err := s.releaseTaskBeforeRemoval(t.Context(), row); !errors.Is(err, errTaskRunnerRemoval) {
				t.Fatal("回收请求已返回，但缺少可信的释放证据")
			}
		})
	}
	ctrl.sample = func() (runner.SandboxMetrics, error) {
		now := time.Now()
		return runner.SandboxMetrics{CollectedAt: now, ActiveRunners: 1, Tasks: []runner.SandboxTaskMetric{
			{TaskID: row.ID, DestroyedAt: &now}, {TaskID: 30},
		}}, nil
	}
	if err := s.releaseTaskBeforeRemoval(t.Context(), row); err != nil || !s.taskRunnerExists(30, time.Now()) {
		t.Fatalf("已确认释放时应保留其他任务的容器状态，err=%v", err)
	}
}

func TestTaskRunnerRemovalNeedsDurableReleaseWhenStoppedOffline(t *testing.T) {
	s, task, _, _ := newRemovalFixture(t, true)
	s.workerCommandRunner = nil
	s.engine.SetRunnerTaskCloserWithCause(nil)
	id := mustTaskID(t, task.ID)
	row := &db.Task{ID: id, Status: "stopped", AntiHoneypotEnabled: true}
	if err := s.releaseTaskBeforeRemoval(t.Context(), row); !errors.Is(err, errTaskRunnerRemoval) {
		t.Fatal("仅有停止状态不能证明沙箱已经释放")
	}
	if err := s.m.pg.SetTaskSandboxRunnerReleased(id, true); err != nil {
		t.Fatal(err)
	}
	if err := s.releaseTaskBeforeRemoval(t.Context(), row); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	s.observeTaskRunners(runner.SandboxMetrics{CollectedAt: now, ActiveRunners: 1, Tasks: []runner.SandboxTaskMetric{{TaskID: id}}}, now)
	if err := s.releaseTaskBeforeRemoval(t.Context(), row); !errors.Is(err, errTaskRunnerRemoval) {
		t.Fatal("当前活动容器应优先于历史回收记录")
	}
}

func (dedicatedRunnerWithoutCloser) UsesDedicatedWorkerRunner() bool { return true }

func (f *taskRunnerLifecycleFake) PauseTask(_ context.Context, taskID int64) error {
	f.pausedTaskID = taskID
	return f.err
}

func (f *taskRunnerLifecycleFake) ResumeTask(_ context.Context, taskID int64) error {
	f.resumedTaskID = taskID
	return f.err
}

func (f *taskRunnerLifecycleFake) CloseTaskWithCause(_ context.Context, taskID int64, cause string) error {
	f.closedTaskID = taskID
	f.cause = cause
	if f.onClose != nil {
		f.onClose()
	}
	return f.err
}

func TestCloseTaskRunnerPreservesUserStopCause(t *testing.T) {
	fake := &taskRunnerLifecycleFake{}
	s := &Server{workerCommandRunner: fake}
	if err := s.closeTaskRunner(context.Background(), 29, runner.TaskDestructionCauseStoppedByUser); err != nil {
		t.Fatal(err)
	}
	if fake.closedTaskID != 29 || fake.cause != runner.TaskDestructionCauseStoppedByUser {
		t.Fatalf("close call=(%d,%q), want (29,%q)", fake.closedTaskID, fake.cause, runner.TaskDestructionCauseStoppedByUser)
	}
}

func TestRunnerIntegrityUnconfirmedReleaseKeepsTaskPaused(t *testing.T) {
	pg := openSandboxIntegrationDB(t)
	row, err := pg.CreateTaskWithOptions("完整性检查", "核对暂停和回收", db.TaskCreateOptions{AntiHoneypotEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	// 上一个执行环境的回收记录不能证明本次回收成功。
	if err := pg.SetTaskSandboxRunnerReleased(row.ID, true); err != nil {
		t.Fatal(err)
	}
	task := taskFromPG(row, nil, nil)
	m := &Manager{pg: pg, tasks: map[string]*Task{task.ID: task}}
	s := newAdmissionTestServer(t, m, nil)
	defer s.Close()
	work := s.engine.execContextFor(t.Context(), task.ID)
	chat, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	s.chatCancel[task.ID] = cancel

	unconfirmed := errors.New("测试回收未确认")
	closer := &taskRunnerLifecycleFake{err: unconfirmed}
	s.workerCommandRunner = &dedicatedTaskRunnerLifecycleFake{closer}
	s.engine.SetRunnerTaskCloserWithCause(func(id int64, cause string) error {
		return s.closeTaskRunner(t.Context(), id, cause)
	})
	s.handleRunnerIntegritySignal(agent.RunnerIntegritySignal{
		TaskID: row.ID, EventType: "runner_rootfs_invalid", Detail: "classification=rootfs_writable",
	})
	if work.Err() == nil || !errors.Is(context.Cause(chat), agent.AbortChatPausedWithTask) {
		t.Fatal("完整性异常后仍有执行或对话未取消")
	}
	if closer.closedTaskID != row.ID || closer.cause != runner.TaskDestructionCauseHoneypotDetected {
		t.Fatal("未按完整性异常原因请求关闭该任务沙箱")
	}
	if _, err := s.admitTaskWhen(task, "resume", admissionWindowChange); !errors.Is(err, errIntegrityResumeRequired) {
		t.Fatalf("回收未确认时定时安排不得恢复任务，实际错误 %v", err)
	}
	if _, err := s.admitPausedTask(task); !errors.Is(err, unconfirmed) {
		t.Fatalf("手动继续应重试回收并报告失败，实际错误 %v", err)
	}
	stored, err := pg.GetTask(row.ID)
	if err != nil || stored == nil || !stored.Paused || stored.Queued || !s.engine.IsPaused(task.ID) || !s.engine.integrityPausePending(task.ID) {
		t.Fatalf("回收重试失败后应继续暂停并保留待确认状态，错误 %v", err)
	}
	if pending, err := pg.TaskRunnerIntegrityReleasePending(t.Context(), row.ID); err != nil || !pending {
		t.Fatalf("数据库未保留待确认事件，错误 %v", err)
	}
	if released, err := pg.TaskSandboxRunnerReleased(row.ID); err != nil || released {
		t.Fatalf("未确认关闭时不应标记为已释放，错误 %v", err)
	}
}

func TestCloseTaskRunnerRejectsDedicatedRunnerWithoutReleaseSupport(t *testing.T) {
	s := &Server{workerCommandRunner: dedicatedRunnerWithoutCloser{}}
	if err := s.closeTaskRunner(context.Background(), 29, runner.TaskDestructionCauseStoppedByUser); err == nil {
		t.Fatal("dedicated Runner without release support was accepted")
	}
}

func TestCloseTaskRunnerRejectsLiveRunnerWithoutReleaseControl(t *testing.T) {
	now := time.Now()
	s := &Server{workerCommandRunner: agent.DirectWorkerCommandRunner{}}
	s.observeTaskRunners(runner.SandboxMetrics{CollectedAt: now, Tasks: []runner.SandboxTaskMetric{{TaskID: 29}}}, now)
	if err := s.closeTaskRunner(context.Background(), 29, runner.TaskDestructionCauseStoppedByUser); err == nil {
		t.Fatal("live Runner without a release controller was reported as released")
	}
}

func TestCloseTaskRunnerPreservesScheduledPauseCause(t *testing.T) {
	fake := &taskRunnerLifecycleFake{}
	s := &Server{workerCommandRunner: fake}
	if err := s.closeTaskRunner(context.Background(), 29, runner.TaskDestructionCauseScheduledPause); err != nil {
		t.Fatal(err)
	}
	if fake.closedTaskID != 29 || fake.cause != runner.TaskDestructionCauseScheduledPause {
		t.Fatalf("close call=(%d,%q), want (29,%q)", fake.closedTaskID, fake.cause, runner.TaskDestructionCauseScheduledPause)
	}
}

func TestCloseTaskRunnerReturnsCleanupFailure(t *testing.T) {
	want := errors.New("runner unavailable")
	s := &Server{workerCommandRunner: &taskRunnerLifecycleFake{err: want}}
	if err := s.closeTaskRunner(context.Background(), 29, runner.TaskDestructionCauseStoppedByUser); !errors.Is(err, want) {
		t.Fatalf("close error=%v, want %v", err, want)
	}
}

func TestTaskRunnerPauseAndResumeUseDedicatedLifecycleController(t *testing.T) {
	fake := &taskRunnerLifecycleFake{}
	s := &Server{workerCommandRunner: fake}
	task := &Task{ID: "29"}
	if err := s.pauseTaskSandbox(context.Background(), task); err != nil {
		t.Fatal(err)
	}
	if fake.pausedTaskID != 29 {
		t.Fatalf("pause task id=%d, want 29", fake.pausedTaskID)
	}
	if err := s.resumeTaskSandbox(context.Background(), task); err != nil {
		t.Fatal(err)
	}
	if fake.resumedTaskID != 29 {
		t.Fatalf("resume task id=%d, want 29", fake.resumedTaskID)
	}
}

func TestSandboxLifecycleErrorTracksPauseAndResumeFailures(t *testing.T) {
	want := errors.New("sandbox control unavailable")
	fake := &taskRunnerLifecycleFake{err: want}
	s := &Server{workerCommandRunner: fake}
	task := &Task{ID: "29"}

	if err := s.pauseTaskSandbox(context.Background(), task); !errors.Is(err, want) {
		t.Fatalf("pause error=%v, want %v", err, want)
	}
	if got := task.lifecycleSnapshot().SandboxError; got == "" {
		t.Fatal("pause failure must be visible in the task lifecycle")
	}

	fake.err = nil
	if err := s.pauseTaskSandbox(context.Background(), task); err != nil {
		t.Fatal(err)
	}
	if got := task.lifecycleSnapshot().SandboxError; got != "" {
		t.Fatalf("successful pause retry retained lifecycle error %q", got)
	}

	fake.err = want
	if err := s.resumeTaskSandbox(context.Background(), task); !errors.Is(err, want) {
		t.Fatalf("resume error=%v, want %v", err, want)
	}
	if got := task.lifecycleSnapshot().SandboxError; got == "" {
		t.Fatal("resume failure must be visible in the task lifecycle")
	}
}

func TestSandboxPauseRequiresSupervisorForIsolatedTask(t *testing.T) {
	task := &Task{ID: "29", AntiHoneypotEnabled: true}
	if err := (&Server{}).pauseTaskSandbox(context.Background(), task); err == nil {
		t.Fatal("isolated task pause succeeded without a Sandbox Supervisor")
	}
	if got := task.lifecycleSnapshot().SandboxError; got == "" {
		t.Fatal("missing Supervisor must be visible in the task lifecycle")
	}
}

func TestIsolatedTaskSandboxLifecycleFailsClosedWithoutDedicatedRunner(t *testing.T) {
	task := &Task{ID: "29", AntiHoneypotEnabled: true}
	s := &Server{workerCommandRunner: agent.DirectWorkerCommandRunner{}}

	if err := s.pauseTaskSandbox(context.Background(), task); err == nil {
		t.Fatal("isolated task pause succeeded with the compatibility Runner")
	}
	if task.lifecycleSnapshot().SandboxError == "" {
		t.Fatal("missing dedicated Runner must be visible as a sandbox lifecycle error")
	}
	if err := s.resumeTaskSandbox(context.Background(), task); err == nil {
		t.Fatal("isolated task resume succeeded with the compatibility Runner")
	}
	if err := s.closeTaskRunnerForTask(context.Background(), task, 29, runner.TaskDestructionCauseStoppedByUser); err == nil {
		t.Fatal("isolated task stop succeeded without a dedicated Runner")
	}
}

func TestStopTaskControlCancelsScopedRunAndReleasesRunner(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	task, err := m.CreateTask("stop fixture", "release isolated runner", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	task.AntiHoneypotEnabled = true
	taskID := mustTaskID(t, task.ID)
	intent, err := task.Store.AddIntent(map[string]any{"summary": "待停止的合成意图"}, 1, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.ApplyTaskPause(task.ID); err != nil {
		t.Fatal(err)
	}
	nodeID, err := task.Store.AddNode(db.KindFinding, map[string]any{"summary": "合成发现"}, 1, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := m.pg.AddFinding(taskID, nodeID, "fixture", "合成报告", db.SeverityLow, "fixture", "fixture", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	conversation, err := m.pg.CreateConversation("reporter", "合成报告会话", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.pg.DeleteConversation(conversation.ID) }()
	if _, err := m.pg.AppendConvActivity(conversation.ID, db.Activity{
		Kind: "user", Detail: fmt.Sprintf("finding recorded: %d\n{}", nodeID),
	}); err != nil {
		t.Fatal(err)
	}
	if queued, err := m.pg.EnqueueTaskIncompleteFindingReportRecoveries(t.Context(), taskID); err != nil || queued != 1 {
		t.Fatalf("初始化报告队列失败：%d %v", queued, err)
	}

	fake := &taskRunnerLifecycleFake{}
	s := newAdmissionTestServer(t, m, nil)
	s.workerCommandRunner = &dedicatedTaskRunnerLifecycleFake{taskRunnerLifecycleFake: fake}
	runCtx, finish, ok := s.startTaskBoundRun(t.Context(), taskID)
	if !ok {
		t.Fatal("未能登记合成报告运行")
	}
	go func() {
		<-runCtx.Done()
		finish()
	}()
	fake.onClose = func() {
		if s.engine.inflightCount(task.ID) != 0 {
			t.Error("释放沙箱前应先等待任务报告停止")
		}
	}
	fake.err = errors.New("temporary Runner cleanup failure")
	if result, err := s.applyTaskControl(task, "stop"); err == nil || result.Status != "stopping" {
		t.Fatalf("清理失败时应保持停止中：result=%+v err=%v", result, err)
	}
	if !errors.Is(context.Cause(runCtx), agent.AbortTaskStoppedByUser) || s.engine.inflightCount(task.ID) != 0 {
		t.Fatal("Runner 清理失败后报告仍应取消并完成收尾")
	}
	if _, err := s.applyTaskControl(task, "resume"); err == nil {
		t.Fatal("停止中任务不能恢复运行")
	}
	if has, err := m.pg.HasFindingReportRecoveries(t.Context(), taskID); err != nil || has {
		t.Fatalf("有未取消的报告队列任务：has=%t err=%v", has, err)
	}
	if finding, err := m.pg.GetFinding(findingID); err != nil || finding == nil {
		t.Fatalf("停止不应丢失已保存的发现：finding=%+v err=%v", finding, err)
	}
	fake.err = nil
	result, err := s.applyTaskControl(task, "stop")
	if err != nil {
		t.Fatal(err)
	}
	if result.Paused || !result.RunnerReleased || result.Status != "stopped" {
		t.Fatalf("stop result=%+v", result)
	}
	if fake.closedTaskID != mustTaskID(t, task.ID) || fake.cause != runner.TaskDestructionCauseStoppedByUser {
		t.Fatalf("close call=(%d,%q)", fake.closedTaskID, fake.cause)
	}
	stored, err := m.pg.GetTask(mustTaskID(t, task.ID))
	if err != nil {
		t.Fatal(err)
	}
	if stored == nil || stored.Paused || stored.Queued || stored.Status != "stopped" || stored.CompletedAt == nil {
		t.Fatalf("stored task=%+v", stored)
	}
	node, err := task.Store.GetNode(intent)
	if err != nil || node == nil || node.State != "stopped" {
		t.Fatalf("未执行的意图未停止：node=%+v err=%v", node, err)
	}
	if _, err := m.pg.QueueTaskArchive(taskID); err != nil {
		t.Fatalf("已停止的任务无法进入归档队列：%v", err)
	}
	plainAntiHoneypotEnabled := false
	plain, err := m.CreateTaskWithOptions("无沙箱任务停止验证", "合成任务", db.TaskCreateOptions{
		AntiHoneypotEnabledOverride: &plainAntiHoneypotEnabled,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(plain.ID, DeleteTaskOptions{}) }()
	s.workerCommandRunner = agent.DirectWorkerCommandRunner{}
	fake.err = errors.New("Sandbox Supervisor unavailable")
	result, err = s.applyTaskControl(plain, "stop")
	if err != nil || result.Status != "stopped" || result.RunnerReleased || fake.closedTaskID != taskID {
		t.Fatalf("未使用沙箱的任务应直接停止：result=%+v err=%v", result, err)
	}
}

func TestTerminalRunnerRetryAndVisibility(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	for _, status := range []string{"done", "failed", "timeout"} {
		t.Run(status, func(t *testing.T) {
			fake := &taskRunnerLifecycleFake{err: errors.New("supervisor unavailable")}
			s := &Server{ctx: t.Context(), m: m, engine: NewEngine(m), workerCommandRunner: &dedicatedTaskRunnerLifecycleFake{fake}}
			task, err := m.CreateTask("terminal runner", "fixture", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer m.DeleteTask(task.ID, DeleteTaskOptions{})
			id, err := parseTaskID(task.ID)
			if err != nil {
				t.Fatal(err)
			}
			if err := m.SetTaskStatus(task.ID, status); err != nil {
				t.Fatal(err)
			}
			s.engine.SetRunnerTaskCloserWithCause(func(id int64, cause string) error { return s.closeTaskRunner(t.Context(), id, cause) })
			if err := m.pg.SetTaskSandboxRunnerReleased(id, true); err != nil {
				t.Fatal(err)
			}
			s.engine.closeRunnerTaskWithCause(id, terminalRunnerCause(status))
			if released, err := m.pg.TaskSandboxRunnerReleased(id); err != nil || released {
				t.Fatal(released, err)
			}
			now := time.Now()
			dto := TaskDTO{Status: status}
			s.applyTaskRunnerLifecycle(&dto, task, now)
			if !dto.RunnerReleasePending || dto.RunnerExists || dto.Status != status {
				t.Fatalf("unavailable: %+v", dto)
			}
			restarted := &Server{m: m}
			legacy := &Task{ID: task.ID}
			persisted := TaskDTO{Status: status}
			restarted.applyTaskRunnerLifecycle(&persisted, legacy, now)
			if !persisted.RunnerReleasePending || persisted.RunnerExists {
				t.Fatalf("lost pending state without supervisor: %+v", persisted)
			}
			states, err := m.pg.TaskSandboxRunnerReleases(t.Context(), 0)
			if err != nil {
				t.Fatal(err)
			}
			listed := TaskDTO{Status: status}
			restarted.applyTaskRunnerSnapshot(&listed, legacy, now, states)
			if !listed.RunnerReleasePending || listed.RunnerExists {
				t.Fatalf("list missed failed release: %+v", listed)
			}
			s.observeTaskRunners(runner.SandboxMetrics{CollectedAt: now, ActiveRunners: 1, Tasks: []runner.SandboxTaskMetric{{TaskID: id}}}, now)
			s.applyTaskRunnerLifecycle(&dto, task, now)
			if !dto.RunnerReleasePending || !dto.RunnerExists || !dto.RunnerActive || dto.Status != status {
				t.Fatalf("live: %+v", dto)
			}
			fake.err = nil
			fake.closedTaskID = 0
			s.retryTerminalRunnerReleases()
			if released, err := m.pg.TaskSandboxRunnerReleased(id); err != nil || !released || fake.closedTaskID != id {
				t.Fatal(released, err, fake.closedTaskID)
			}
			now = now.Add(time.Second)
			s.observeTaskRunners(runner.SandboxMetrics{CollectedAt: now}, now)
			s.applyTaskRunnerLifecycle(&dto, task, now)
			if dto.RunnerExists || dto.RunnerReleasePending || !dto.RunnerReleased {
				t.Fatalf("released: %+v", dto)
			}
			fake.closedTaskID = 0
			if err := m.SetTaskStatus(task.ID, "running"); err != nil {
				t.Fatal(err)
			}
			s.engine.releaseTerminalRunner(task, id, terminalRunnerCause(status))
			if fake.closedTaskID != 0 {
				t.Fatal("closed revived task")
			}
		})
	}
}
