<<<<<<< ours
package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vermilion/agent"
)

func TestEngineDeleteBarrierRejectsNewTaskOperations(t *testing.T) {
	e := NewEngine(nil)
	const taskID = "42"

	if !e.beginTaskOperation(taskID) {
		t.Fatal("first task operation should be admitted")
	}
	if !e.BeginDelete(taskID) {
		t.Fatal("first delete should install the barrier")
	}
	if !e.IsDeleting(taskID) {
		t.Fatal("delete barrier should be visible")
	}
	if !e.IsPaused(taskID) {
		t.Fatal("delete should temporarily pause task execution")
	}
	if e.beginTaskOperation(taskID) {
		t.Fatal("operation started after BeginDelete returned")
	}
	if got := e.inflightCount(taskID); got != 1 {
		t.Fatalf("existing operation must remain drainable, inflight=%d", got)
	}
	e.decInflight(taskID)

	if e.BeginDelete(taskID) {
		t.Fatal("duplicate delete must not acquire the barrier")
	}
	e.AbortDelete(taskID, false)
	if e.IsPaused(taskID) {
		t.Fatal("aborted delete should restore a previously running task")
	}
	if !e.beginTaskOperation(taskID) {
		t.Fatal("aborting deletion should reopen operation admission")
	}
	e.decInflight(taskID)
}

func TestAbortDeletePreservesExistingPause(t *testing.T) {
	e := NewEngine(nil)
	e.Pause("42", agent.AbortPausedByUser)
	if !e.BeginDelete("42") {
		t.Fatal("delete barrier should be installed")
	}
	e.AbortDelete("42", true)
	if !e.IsPaused("42") {
		t.Fatal("aborted delete must preserve a pre-existing user pause")
	}
}

func TestBeginTaskDeleteSerializesWithLifecycleLock(t *testing.T) {
	s := &Server{engine: NewEngine(nil)}
	s.concMu.Lock()
	done := make(chan bool, 1)
	go func() { done <- s.beginTaskDelete("42") }()

	select {
	case <-done:
		t.Fatal("delete barrier bypassed the lifecycle lock")
	case <-time.After(20 * time.Millisecond):
	}
	if s.engine.IsDeleting("42") {
		t.Fatal("delete barrier was installed before concMu was released")
	}
	s.concMu.Unlock()
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("delete barrier was not installed after lifecycle lock release")
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for delete barrier")
	}
	s.engine.AbortDelete("42", false)
}

func TestDeletingRunningTaskKeepsConcurrencySlotUntilCommit(t *testing.T) {
	task := &Task{ID: "42", Status: "running"}
	s := &Server{engine: NewEngine(nil)}
	if !s.engine.BeginDelete(task.ID) {
		t.Fatal("install delete barrier")
	}
	if !s.occupiesConcurrencySlot(task) {
		t.Fatal("temporary delete pause released the running task's slot before commit")
	}
	s.engine.AbortDelete(task.ID, false)
}

func TestTaskLifecycleRechecksDeleteBarrierAfterConcLock(t *testing.T) {
	task := &Task{ID: "42", notify: make(chan struct{}, 1)}
	m := &Manager{tasks: map[string]*Task{task.ID: task}}
	s := &Server{m: m, engine: NewEngine(m)}

	s.concMu.Lock()
	started := make(chan struct{})
	pauseDone := make(chan error, 1)
	go func() {
		close(started)
		_, err := s.applyTaskControl(task, "pause")
		pauseDone <- err
	}()
	<-started
	if !s.engine.BeginDelete(task.ID) {
		t.Fatal("install delete barrier")
	}
	s.concMu.Unlock()
	if err := <-pauseDone; err == nil || !strings.Contains(err.Error(), "正在删除") {
		t.Fatalf("pause passed a delete barrier installed while waiting for concMu: %v", err)
	}
	s.engine.AbortDelete(task.ID, false)

	s.concMu.Lock()
	started = make(chan struct{})
	admitDone := make(chan error, 1)
	go func() {
		close(started)
		_, err := s.admitTask(task, "resume")
		admitDone <- err
	}()
	<-started
	if !s.engine.BeginDelete(task.ID) {
		t.Fatal("install second delete barrier")
	}
	s.concMu.Unlock()
	if err := <-admitDone; err == nil || !strings.Contains(err.Error(), "being deleted") {
		t.Fatalf("admission passed a delete barrier installed while waiting for concMu: %v", err)
	}
	s.engine.AbortDelete(task.ID, false)
}

func TestAbortTaskDeleteUsesPersistedPauseAndQueueState(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	task, err := m.CreateTask("delete abort state", "restore persisted barrier", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	s := &Server{m: m, engine: NewEngine(m)}

	// An engine-only pause is not authoritative. The committed task is running,
	// so aborting deletion must clear this stale in-memory barrier.
	s.engine.Pause(task.ID, agent.AbortPausedByUser)
	if !s.beginTaskDelete(task.ID) {
		t.Fatal("install first delete barrier")
	}
	s.abortTaskDelete(task.ID)
	if s.engine.IsPaused(task.ID) {
		t.Fatal("stale engine pause survived although the persisted task is running")
	}

	// A queued row must retain its execution barrier even when BeginDelete saw the
	// engine as running. This specifically guards against restoring a stale snapshot.
	if err := m.EnqueueTask(task.ID, "resume"); err != nil {
		t.Fatal(err)
	}
	if !s.beginTaskDelete(task.ID) {
		t.Fatal("install second delete barrier")
	}
	s.abortTaskDelete(task.ID)
	if !s.engine.IsPaused(task.ID) {
		t.Fatal("persisted queued task lost its execution barrier after abort")
	}
}

func TestStopTaskCancelsRuntimeAndClearsLifecycleState(t *testing.T) {
	e := NewEngine(nil)
	const taskID = "42"
	e.deleteMu.RLock()
	rt := e.registerTaskRoutines(context.Background(), taskID, 1)
	e.started.Store(taskID, true)
	e.lastAct.Store(taskID, int64(1))
	e.paused.Store(taskID, true)
	e.plannerRound.Store(taskID, 3)
	e.coordStarted.Store(taskID, true)
	e.deleteMu.RUnlock()

	done := make(chan struct{})
	runTaskRoutine(rt, "test", func(ctx context.Context) {
		<-ctx.Done()
		close(done)
	})
	e.StopTask(taskID)

	select {
	case <-done:
	default:
		t.Fatal("task runtime was not cancelled before StopTask returned")
	}
	if e.Started(taskID) || e.IsPaused(taskID) || e.IsDeleting(taskID) {
		t.Fatalf("task lifecycle maps were not cleared: started=%v paused=%v deleting=%v",
			e.Started(taskID), e.IsPaused(taskID), e.IsDeleting(taskID))
	}
	if _, ok := e.lastAct.Load(taskID); ok {
		t.Fatal("last activity state was retained")
	}
	if _, ok := e.plannerRound.Load(taskID); ok {
		t.Fatal("planner round state was retained")
	}
	if _, ok := e.coordStarted.Load(taskID); ok {
		t.Fatal("deadline coordinator state was retained")
	}
	e.runtimeMu.Lock()
	_, retained := e.runtimes[taskID]
	e.runtimeMu.Unlock()
	if retained {
		t.Fatal("task runtime retained after StopTask")
	}
}

func TestCanonicalTaskID(t *testing.T) {
	for raw, want := range map[string]string{"42": "42", "00042": "42", "+42": "42"} {
		if got, ok := canonicalTaskID(raw); !ok || got != want {
			t.Fatalf("canonicalTaskID(%q)=(%q,%v), want (%q,true)", raw, got, ok, want)
		}
	}
	for _, raw := range []string{"", "0", "-1", "abc", "42x"} {
		if got, ok := canonicalTaskID(raw); ok {
			t.Fatalf("canonicalTaskID(%q)=(%q,true), want invalid", raw, got)
		}
	}
}

func TestCancelChatThenWaitTaskQuiescent(t *testing.T) {
	e := NewEngine(nil)
	chatCtx, chatCancel := context.WithCancelCause(context.Background())
	s := &Server{
		engine:     e,
		chatBusy:   map[string]bool{"7": true},
		chatCancel: map[string]context.CancelCauseFunc{"7": chatCancel},
	}
	if !e.beginTaskOperation("7") {
		t.Fatal("task operation should be admitted")
	}

	cancelObserved := make(chan struct{})
	releaseChat := make(chan struct{})
	go func() {
		<-chatCtx.Done()
		close(cancelObserved)
		<-releaseChat
		s.finishTaskChat("7", chatCancel)
	}()
	if !s.cancelTaskChat("7", agent.AbortTaskDeleted) {
		t.Fatal("expected active chat to be cancelled")
	}
	<-cancelObserved

	waitDone := make(chan error, 1)
	waitCtx, waitCancel := context.WithTimeout(context.Background(), time.Second)
	defer waitCancel()
	go func() { waitDone <- s.waitTaskQuiescent(waitCtx, "7") }()

	select {
	case err := <-waitDone:
		t.Fatalf("wait returned while chat and engine operation were active: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	close(releaseChat)
	select {
	case err := <-waitDone:
		t.Fatalf("wait returned while engine operation was active: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	e.decInflight("7")
	if err := <-waitDone; err != nil {
		t.Fatalf("wait for quiescence: %v", err)
	}
}

func TestWaitTaskQuiescentHonorsContext(t *testing.T) {
	s := &Server{
		engine:     NewEngine(nil),
		chatBusy:   map[string]bool{"9": true},
		chatCancel: map[string]context.CancelCauseFunc{},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := s.waitTaskQuiescent(ctx, "9"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline exceeded, got %v", err)
	}
}

func TestTaskChatStatusUsesAuthoritativeBusyState(t *testing.T) {
	m := &Manager{tasks: map[string]*Task{"7": {ID: "7"}}}
	s := &Server{
		m:          m,
		chatBusy:   map[string]bool{"7": true},
		chatCancel: map[string]context.CancelCauseFunc{},
	}
	req := httptest.NewRequest(http.MethodGet, "/api/tasks/7/chat/status", nil)
	req.SetPathValue("id", "7")
	rec := httptest.NewRecorder()

	s.taskChatStatus(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	var got struct {
		Running bool `json:"running"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if !got.Running {
		t.Fatal("busy main-agent turn was reported idle")
	}
}

func TestTaskChatUploadRejectsDeleteBarrierBeforeCreatingDirectory(t *testing.T) {
	dataDir := t.TempDir()
	m := &Manager{dir: dataDir, tasks: map[string]*Task{"7": {ID: "7"}}}
	s := &Server{m: m, engine: NewEngine(m)}
	if !s.engine.BeginDelete("7") {
		t.Fatal("delete barrier should be installed")
	}

	req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=task&id=7", nil)
	rec := httptest.NewRecorder()
	s.chatUpload(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 while deleting, got %d: %s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(dataDir, "tasks", "7")); !os.IsNotExist(err) {
		t.Fatalf("upload must not recreate task directory, stat err=%v", err)
	}
}

func TestCommittedTaskDeleteReturnsSuccessWithCleanupWarning(t *testing.T) {
	rec := httptest.NewRecorder()
	result := DeleteTaskResult{Deleted: "7", FilesDeleted: true}
	err := &taskDeleteCommittedError{err: errors.New("remove staged task files: permission denied")}

	writeCommittedTaskDelete(rec, result, err)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	var got DeleteTaskResult
	if decodeErr := json.NewDecoder(rec.Body).Decode(&got); decodeErr != nil {
		t.Fatal(decodeErr)
	}
	if got.Deleted != "7" || !got.FilesDeleted || !strings.Contains(got.CleanupWarning, "cleanup incomplete") {
		t.Fatalf("unexpected response: %+v", got)
	}
}
=======
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wpsec/ARTEX-local/agent"
	"github.com/wpsec/ARTEX-local/runner"
)

func TestEngineDeleteBarrierRejectsNewTaskOperations(t *testing.T) {
	e := NewEngine(nil)
	const taskID = "42"

	if !e.beginTaskOperation(taskID) {
		t.Fatal("first task operation should be admitted")
	}
	if !e.BeginDelete(taskID) {
		t.Fatal("first delete should install the barrier")
	}
	if !e.IsDeleting(taskID) {
		t.Fatal("delete barrier should be visible")
	}
	if !e.IsPaused(taskID) {
		t.Fatal("delete should temporarily pause task execution")
	}
	if e.beginTaskOperation(taskID) {
		t.Fatal("operation started after BeginDelete returned")
	}
	if got := e.inflightCount(taskID); got != 1 {
		t.Fatalf("existing operation must remain drainable, inflight=%d", got)
	}
	e.decInflight(taskID)

	if e.BeginDelete(taskID) {
		t.Fatal("duplicate delete must not acquire the barrier")
	}
	e.AbortDelete(taskID, false)
	if e.IsPaused(taskID) {
		t.Fatal("aborted delete should restore a previously running task")
	}
	if !e.beginTaskOperation(taskID) {
		t.Fatal("aborting deletion should reopen operation admission")
	}
	e.decInflight(taskID)
}

func TestAbortDeletePreservesExistingPause(t *testing.T) {
	e := NewEngine(nil)
	e.Pause("42", agent.AbortPausedByUser)
	if !e.BeginDelete("42") {
		t.Fatal("delete barrier should be installed")
	}
	e.AbortDelete("42", true)
	if !e.IsPaused("42") {
		t.Fatal("aborted delete must preserve a pre-existing user pause")
	}
}

func TestBeginTaskDeleteSerializesWithLifecycleLock(t *testing.T) {
	s := &Server{engine: NewEngine(nil)}
	s.concMu.Lock()
	done := make(chan bool, 1)
	go func() { done <- s.beginTaskDelete("42") }()

	select {
	case <-done:
		t.Fatal("delete barrier bypassed the lifecycle lock")
	case <-time.After(20 * time.Millisecond):
	}
	if s.engine.IsDeleting("42") {
		t.Fatal("delete barrier was installed before concMu was released")
	}
	s.concMu.Unlock()
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("delete barrier was not installed after lifecycle lock release")
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for delete barrier")
	}
	s.engine.AbortDelete("42", false)
}

func TestDeletingRunningTaskKeepsConcurrencySlotUntilCommit(t *testing.T) {
	task := &Task{ID: "42", Status: "running"}
	s := &Server{engine: NewEngine(nil)}
	if !s.engine.BeginDelete(task.ID) {
		t.Fatal("install delete barrier")
	}
	if !s.occupiesConcurrencySlot(task) {
		t.Fatal("temporary delete pause released the running task's slot before commit")
	}
	s.engine.AbortDelete(task.ID, false)
}

func TestTaskLifecycleRechecksDeleteBarrierAfterConcLock(t *testing.T) {
	task := &Task{ID: "42", notify: make(chan struct{}, 1)}
	m := &Manager{tasks: map[string]*Task{task.ID: task}}
	s := &Server{m: m, engine: NewEngine(m)}

	s.concMu.Lock()
	started := make(chan struct{})
	pauseDone := make(chan error, 1)
	go func() {
		close(started)
		_, err := s.applyTaskControl(task, "pause")
		pauseDone <- err
	}()
	<-started
	if !s.engine.BeginDelete(task.ID) {
		t.Fatal("install delete barrier")
	}
	s.concMu.Unlock()
	if err := <-pauseDone; err == nil || !strings.Contains(err.Error(), "正在删除") {
		t.Fatalf("pause passed a delete barrier installed while waiting for concMu: %v", err)
	}
	s.engine.AbortDelete(task.ID, false)

	s.concMu.Lock()
	started = make(chan struct{})
	admitDone := make(chan error, 1)
	go func() {
		close(started)
		_, err := s.admitTask(task, "resume")
		admitDone <- err
	}()
	<-started
	if !s.engine.BeginDelete(task.ID) {
		t.Fatal("install second delete barrier")
	}
	s.concMu.Unlock()
	if err := <-admitDone; err == nil || !strings.Contains(err.Error(), "being deleted") {
		t.Fatalf("admission passed a delete barrier installed while waiting for concMu: %v", err)
	}
	s.engine.AbortDelete(task.ID, false)
}

func TestAbortTaskDeleteUsesPersistedPauseAndQueueState(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	task, err := m.CreateTask("delete abort state", "restore persisted barrier", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	s := &Server{m: m, engine: NewEngine(m)}

	// An engine-only pause is not authoritative. The committed task is running,
	// so aborting deletion must clear this stale in-memory barrier.
	s.engine.Pause(task.ID, agent.AbortPausedByUser)
	if !s.beginTaskDelete(task.ID) {
		t.Fatal("install first delete barrier")
	}
	s.abortTaskDelete(task.ID)
	if s.engine.IsPaused(task.ID) {
		t.Fatal("stale engine pause survived although the persisted task is running")
	}

	// A queued row must retain its execution barrier even when BeginDelete saw the
	// engine as running. This specifically guards against restoring a stale snapshot.
	if err := m.EnqueueTask(task.ID, "resume"); err != nil {
		t.Fatal(err)
	}
	if !s.beginTaskDelete(task.ID) {
		t.Fatal("install second delete barrier")
	}
	s.abortTaskDelete(task.ID)
	if !s.engine.IsPaused(task.ID) {
		t.Fatal("persisted queued task lost its execution barrier after abort")
	}
}

func TestDeletePersistsHoldBeforeRunnerRelease(t *testing.T) {
	for _, tc := range []struct {
		name             string
		queued, isolated bool
	}{
		{name: "running"},
		{name: "isolated", isolated: true},
		{name: "queued", queued: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, task, ctrl, path := newRemovalFixture(t, tc.isolated)
			id := mustTaskID(t, task.ID)
			if err := s.m.ApplyTaskAdmission(task.ID, task.lifecycleSnapshot().Status, "running", tc.queued, "resume", false, true); err != nil {
				t.Fatal(err)
			}
			attempts := 0
			ctrl.onClose = func() {
				attempts++
				persisted, err := s.m.pg.GetTask(id)
				if err != nil || persisted == nil || !persisted.Paused || persisted.Queued || !s.engine.IsDeleting(task.ID) {
					t.Errorf("发起远端回收前必须持久暂停并退出队列，err=%v", err)
				}
			}
			remove := func() int {
				req := httptest.NewRequest(http.MethodDelete, "/tasks", strings.NewReader(`{"delete_files":true}`))
				req.SetPathValue("id", task.ID)
				res := httptest.NewRecorder()
				s.pgDeleteTask(res, req)
				return res.Code
			}
			if status := remove(); status != http.StatusConflict || attempts != 1 {
				t.Fatalf("回收失败时应取消删除，HTTP %d attempts=%d", status, attempts)
			}
			assertTaskRetained(t, s, task, path)
			state := task.lifecycleSnapshot()
			if !state.Paused || state.Queued || state.SandboxError == "" || ctrl.pausedTaskID != id ||
				s.resolvedTaskStatus(task) != "sandbox_lifecycle_error" {
				t.Fatal("释放和冻结均失败后必须阻止自动调度并显示异常")
			}
			if _, err := s.applyTaskControl(task, "resume"); err == nil {
				t.Fatal("未确认沙箱状态时不应允许直接恢复")
			}
			reloaded := &Manager{pg: s.m.pg, tasks: map[string]*Task{}}
			reloaded.LoadExisting()
			after, ok := reloaded.Task(task.ID)
			if !ok || !after.lifecycleSnapshot().Paused || after.lifecycleSnapshot().Queued {
				t.Fatal("重新加载任务后必须保持暂停且不进入调度队列")
			}
			ctrl.err = nil
			if status := remove(); status != http.StatusOK || attempts != 2 || s.engine.IsPaused(task.ID) || s.engine.IsDeleting(task.ID) {
				t.Fatalf("重试成功后应清除执行屏障，HTTP %d attempts=%d", status, attempts)
			}
		})
	}
}

type deleteFallbackRunner struct {
	*dedicatedTaskRunnerLifecycleFake
}

func (r *deleteFallbackRunner) PauseTask(ctx context.Context, taskID int64) error {
	if _, bounded := ctx.Deadline(); !bounded || ctx.Err() != nil {
		return errors.New("冻结上下文已取消或没有截止时间")
	}
	r.pausedTaskID = taskID
	return nil
}

func (r *deleteFallbackRunner) SandboxMetrics(context.Context) (runner.SandboxMetrics, error) {
	return runner.SandboxMetrics{CollectedAt: time.Now(), ActiveRunners: 1, Tasks: []runner.SandboxTaskMetric{
		{TaskID: r.pausedTaskID, Paused: true},
	}}, nil
}

func TestDeleteDisconnectStillFreezesRunner(t *testing.T) {
	s, task, ctrl, path := newRemovalFixture(t, true)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ctrl.onClose = cancel
	s.workerCommandRunner = &deleteFallbackRunner{&dedicatedTaskRunnerLifecycleFake{ctrl}}
	req := httptest.NewRequestWithContext(ctx, http.MethodDelete, "/tasks", strings.NewReader(`{"delete_files":true}`))
	req.SetPathValue("id", task.ID)
	res := httptest.NewRecorder()
	s.pgDeleteTask(res, req)
	assertTaskRetained(t, s, task, path)
	dto := TaskDTO{Status: s.resolvedTaskStatus(task)}
	s.applyTaskRunnerLifecycle(&dto, task, time.Now())
	if res.Code != http.StatusConflict || ctx.Err() == nil || ctrl.pausedTaskID != mustTaskID(t, task.ID) ||
		!dto.RunnerPaused || dto.RunnerReleased || task.lifecycleSnapshot().SandboxError != "" {
		t.Fatalf("客户端断开后应独立确认冻结，不能标为已释放，HTTP %d", res.Code)
	}
}

func TestDeleteDoesNotReleaseBeforeDurablePause(t *testing.T) {
	s, task, ctrl, _ := newRemovalFixture(t, false)
	if err := s.m.ApplyTaskAdmission(task.ID, task.lifecycleSnapshot().Status, "running", false, "", false, true); err != nil {
		t.Fatal(err)
	}
	row, err := s.m.pg.GetTask(mustTaskID(t, task.ID))
	if err != nil || row == nil || !s.beginTaskDelete(task.ID) {
		t.Fatalf("准备合成任务失败，err=%v", err)
	}
	defer s.abortTaskDelete(task.ID)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := s.prepareRunnerForDelete(ctx, task.ID, row); err == nil ||
		ctrl.closedTaskID != 0 || ctrl.pausedTaskID != 0 || task.lifecycleSnapshot().Paused {
		t.Fatal("暂停写入失败时必须在发送远端操作前退出")
	}
}

func TestDeleteRetainsHoldWhenCommitFailsAfterRelease(t *testing.T) {
	s, task, ctrl, path := newRemovalFixture(t, true)
	if err := s.m.ApplyTaskAdmission(task.ID, task.lifecycleSnapshot().Status, "running", false, "", false, true); err != nil {
		t.Fatal(err)
	}
	id := mustTaskID(t, task.ID)
	ctrl.err = nil
	// 故障仅作用于本测试创建的行，模拟远端回收已生效而本地事务回滚。
	name := fmt.Sprintf("test_release_rollback_%d", id)
	if _, err := s.m.pg.Exec(fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $body$
BEGIN RAISE EXCEPTION 'synthetic delete failure'; END $body$`, name)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := s.m.pg.Exec(fmt.Sprintf("DROP TRIGGER IF EXISTS %s ON tasks", name)); err != nil {
			t.Error(err)
		}
		if _, err := s.m.pg.Exec(fmt.Sprintf("DROP FUNCTION IF EXISTS %s()", name)); err != nil {
			t.Error(err)
		}
	})
	if _, err := s.m.pg.Exec(fmt.Sprintf(`CREATE TRIGGER %s BEFORE DELETE ON tasks
FOR EACH ROW WHEN (OLD.id = %d) EXECUTE FUNCTION %s()`, name, id, name)); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodDelete, "/tasks", strings.NewReader(`{"delete_files":true}`))
	req.SetPathValue("id", task.ID)
	res := httptest.NewRecorder()
	s.pgDeleteTask(res, req)
	if res.Code != http.StatusInternalServerError || ctrl.closedTaskID != id {
		t.Fatalf("必须先完成远端回收再遇到数据库提交失败，HTTP %d", res.Code)
	}
	assertTaskRetained(t, s, task, path)
	if ctrl.pausedTaskID != 0 || task.lifecycleSnapshot().SandboxError != "" {
		t.Fatal("已确认回收时不应再次冻结容器或误报沙箱异常")
	}
}

func TestStopTaskCancelsRuntimeAndClearsLifecycleState(t *testing.T) {
	e := NewEngine(nil)
	const taskID = "42"
	e.deleteMu.RLock()
	rt := e.registerTaskRoutines(context.Background(), taskID, 1)
	e.started.Store(taskID, true)
	e.lastAct.Store(taskID, int64(1))
	e.paused.Store(taskID, true)
	e.plannerRound.Store(taskID, 3)
	e.coordStarted.Store(taskID, true)
	e.deleteMu.RUnlock()

	done := make(chan struct{})
	runTaskRoutine(rt, func(ctx context.Context) {
		<-ctx.Done()
		close(done)
	})
	e.StopTask(taskID)

	select {
	case <-done:
	default:
		t.Fatal("task runtime was not cancelled before StopTask returned")
	}
	if e.Started(taskID) || e.IsPaused(taskID) || e.IsDeleting(taskID) {
		t.Fatalf("task lifecycle maps were not cleared: started=%v paused=%v deleting=%v",
			e.Started(taskID), e.IsPaused(taskID), e.IsDeleting(taskID))
	}
	if _, ok := e.lastAct.Load(taskID); ok {
		t.Fatal("last activity state was retained")
	}
	if _, ok := e.plannerRound.Load(taskID); ok {
		t.Fatal("planner round state was retained")
	}
	if _, ok := e.coordStarted.Load(taskID); ok {
		t.Fatal("deadline coordinator state was retained")
	}
	e.runtimeMu.Lock()
	_, retained := e.runtimes[taskID]
	e.runtimeMu.Unlock()
	if retained {
		t.Fatal("task runtime retained after StopTask")
	}
}

func TestCanonicalTaskID(t *testing.T) {
	for raw, want := range map[string]string{"42": "42", "00042": "42", "+42": "42"} {
		if got, ok := canonicalTaskID(raw); !ok || got != want {
			t.Fatalf("canonicalTaskID(%q)=(%q,%v), want (%q,true)", raw, got, ok, want)
		}
	}
	for _, raw := range []string{"", "0", "-1", "abc", "42x"} {
		if got, ok := canonicalTaskID(raw); ok {
			t.Fatalf("canonicalTaskID(%q)=(%q,true), want invalid", raw, got)
		}
	}
}

func TestCancelChatThenWaitTaskQuiescent(t *testing.T) {
	e := NewEngine(nil)
	chatCtx, chatCancel := context.WithCancelCause(context.Background())
	s := &Server{
		engine:     e,
		chatBusy:   map[string]bool{"7": true},
		chatCancel: map[string]context.CancelCauseFunc{"7": chatCancel},
	}
	if !e.beginTaskOperation("7") {
		t.Fatal("task operation should be admitted")
	}

	cancelObserved := make(chan struct{})
	releaseChat := make(chan struct{})
	go func() {
		<-chatCtx.Done()
		close(cancelObserved)
		<-releaseChat
		s.finishTaskChat("7", chatCancel)
	}()
	if !s.cancelTaskChat("7", agent.AbortTaskDeleted) {
		t.Fatal("expected active chat to be cancelled")
	}
	<-cancelObserved

	waitDone := make(chan error, 1)
	waitCtx, waitCancel := context.WithTimeout(context.Background(), time.Second)
	defer waitCancel()
	go func() { waitDone <- s.waitTaskQuiescent(waitCtx, "7") }()

	select {
	case err := <-waitDone:
		t.Fatalf("wait returned while chat and engine operation were active: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	close(releaseChat)
	select {
	case err := <-waitDone:
		t.Fatalf("wait returned while engine operation was active: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	e.decInflight("7")
	if err := <-waitDone; err != nil {
		t.Fatalf("wait for quiescence: %v", err)
	}
}

func TestWaitTaskQuiescentHonorsContext(t *testing.T) {
	s := &Server{
		engine:     NewEngine(nil),
		chatBusy:   map[string]bool{"9": true},
		chatCancel: map[string]context.CancelCauseFunc{},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := s.waitTaskQuiescent(ctx, "9"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline exceeded, got %v", err)
	}
}

func TestTaskChatStatusUsesAuthoritativeBusyState(t *testing.T) {
	m := &Manager{tasks: map[string]*Task{"7": {ID: "7"}}}
	s := &Server{
		m:          m,
		chatBusy:   map[string]bool{"7": true},
		chatCancel: map[string]context.CancelCauseFunc{},
	}
	req := httptest.NewRequest(http.MethodGet, "/api/tasks/7/chat/status", nil)
	req.SetPathValue("id", "7")
	rec := httptest.NewRecorder()

	s.taskChatStatus(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	var got struct {
		Running bool `json:"running"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if !got.Running {
		t.Fatal("busy main-agent turn was reported idle")
	}
}

func TestTaskChatUploadRejectsDeleteBarrierBeforeCreatingDirectory(t *testing.T) {
	dataDir := t.TempDir()
	m := &Manager{dir: dataDir, tasks: map[string]*Task{"7": {ID: "7"}}}
	s := &Server{m: m, engine: NewEngine(m)}
	if !s.engine.BeginDelete("7") {
		t.Fatal("delete barrier should be installed")
	}

	req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=task&id=7", nil)
	rec := httptest.NewRecorder()
	s.chatUpload(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 while deleting, got %d: %s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(dataDir, "tasks", "7")); !os.IsNotExist(err) {
		t.Fatalf("upload must not recreate task directory, stat err=%v", err)
	}
}

func TestCommittedTaskDeleteReturnsSuccessWithCleanupWarning(t *testing.T) {
	rec := httptest.NewRecorder()
	result := DeleteTaskResult{Deleted: "7", FilesDeleted: true}
	err := &taskDeleteCommittedError{err: errors.New("remove staged task files: permission denied")}

	writeCommittedTaskDelete(rec, result, err)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	var got DeleteTaskResult
	if decodeErr := json.NewDecoder(rec.Body).Decode(&got); decodeErr != nil {
		t.Fatal(decodeErr)
	}
	if got.Deleted != "7" || !got.FilesDeleted || !strings.Contains(got.CleanupWarning, "cleanup incomplete") {
		t.Fatalf("unexpected response: %+v", got)
	}
}
>>>>>>> theirs
