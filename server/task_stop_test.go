package server

import (
	"strconv"
	"testing"
	"time"
)

func TestStopTaskReleasesRunnerForPreviouslyStoppedTask(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()

	task, err := m.CreateTask("legacy stopped task", "release its stale Runner", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer m.DeleteTask(task.ID, DeleteTaskOptions{})
	task.AntiHoneypotEnabled = true
	taskID := parseTaskIDForTest(t, task.ID)
	if _, err := m.pg.Exec(`UPDATE tasks SET status='stopped', paused=false, completed_at=now() WHERE id=$1`, taskID); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetTaskSandboxRunnerReleased(taskID, false); err != nil {
		t.Fatal(err)
	}
	task.updateLifecycle(func(state *taskLifecycleState) {
		state.Status = "stopped"
		state.Paused = false
		state.CompletedAt = time.Now().Unix()
	})

	closer := &taskRunnerLifecycleFake{}
	s := newAdmissionTestServer(t, m, nil)
	s.workerCommandRunner = &dedicatedTaskRunnerLifecycleFake{taskRunnerLifecycleFake: closer}
	result, err := s.stopTask(task)
	if err != nil {
		t.Fatalf("retrying a legacy stopped task failed: %v", err)
	}
	if result.Status != "stopped" || !result.RunnerReleased {
		t.Fatalf("stop result=%+v, want stopped with confirmed Runner release", result)
	}
	if closer.closedTaskID != taskID {
		t.Fatalf("closed task id=%d, want %s", closer.closedTaskID, task.ID)
	}
	released, err := m.pg.TaskSandboxRunnerReleased(closer.closedTaskID)
	if err != nil || !released {
		t.Fatalf("persisted Runner release=%v, err=%v; want true", released, err)
	}
	if lifecycle := task.lifecycleSnapshot(); lifecycle.Status != "stopped" {
		t.Fatalf("task lifecycle status=%q, want stopped", lifecycle.Status)
	}
}

func parseTaskIDForTest(t *testing.T, raw string) int64 {
	t.Helper()
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		t.Fatalf("invalid test task id %q: %v", raw, err)
	}
	return id
}
