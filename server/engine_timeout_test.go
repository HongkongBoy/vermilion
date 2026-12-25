package server

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestDeadlineRetryDoesNotReplaySettlement(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	task, err := m.CreateTask("deadline", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer m.DeleteTask(task.ID, DeleteTaskOptions{})
	e := NewEngine(m)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if e.runFinalPlannerRoundWithin(ctx, task, 5*time.Millisecond) || ctx.Err() != nil {
		t.Fatal("unbounded readiness wait")
	}
	e.markSettling(task.ID)
	calls, closed := 0, 0
	e.SetRunnerTaskCloser(func(int64) { closed++ })
	e.persistDeadline(ctx, task, false, func(id string, met bool) (string, bool, error) {
		calls++
		if calls == 1 {
			return "", false, errors.New("injected commit failure")
		}
		return m.finishAtDeadline(id, met)
	})
	if calls != 2 || closed != 1 || m.TaskStatus(task.ID) != "timeout" || e.inflightCount(task.ID) != 0 {
		t.Fatal(calls, closed, m.TaskStatus(task.ID))
	}
	e.BeginDelete(task.ID)
	e.persistDeadline(ctx, task, false, func(string, bool) (string, bool, error) { t.Fatal("retried after delete"); return "", false, nil })
}

func TestDeadlineRetryReconcilesLostCommitAndRespectsStop(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	for _, status := range []string{"timeout", "stopping"} {
		t.Run(status, func(t *testing.T) {
			task, err := m.CreateTask("deadline retry", "fixture", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer m.DeleteTask(task.ID, DeleteTaskOptions{})
			e := NewEngine(m)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			id, err := parseTaskID(task.ID)
			if err != nil {
				t.Fatal(err)
			}
			e.markSettling(task.ID)
			calls, closes := 0, 0
			e.SetRunnerTaskCloser(func(int64) { closes++ })
			e.persistDeadline(ctx, task, false, func(key string, met bool) (string, bool, error) {
				calls++
				if calls > 1 {
					return m.finishAtDeadline(key, met)
				}
				if status == "timeout" {
					if won, err := m.pg.SetTerminalStatusGuarded(id, status); err != nil || !won {
						t.Fatal("commit", err)
					}
				} else if err := m.SetTaskStatus(key, status); err != nil {
					t.Fatal(err)
				}
				return "", false, errors.New("lost acknowledgement")
			})
			if m.TaskStatus(task.ID) != status || e.inflightCount(task.ID) != 0 ||
				(status == "timeout" && (calls != 2 || closes != 1)) ||
				(status == "stopping" && (calls != 1 || closes != 0)) {
				t.Fatal(m.TaskStatus(task.ID), calls, closes)
			}
		})
	}
}
