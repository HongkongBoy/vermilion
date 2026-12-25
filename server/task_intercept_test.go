package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTaskInterceptToggleOwnershipAndConcurrentDelete(t *testing.T) {
	pg := openSandboxIntegrationDB(t)
	s := &Server{m: &Manager{pg: pg}}
	create := func() int64 {
		task, err := pg.CreateTask("intercept toggle", "fixture", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := pg.DeleteTask(task.ID); err != nil {
				t.Error(err)
			}
		})
		return task.ID
	}
	owner, other := create(), create()
	rule, err := pg.Assets().CreateTaskInterceptRule(owner, "block", "exact_domain", "fixture.example", "", true)
	if err != nil {
		t.Fatal(err)
	}
	toggle := func(taskID int64) int {
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"enabled":false}`))
		r.SetPathValue("id", i64s(taskID))
		r.SetPathValue("rid", i64s(rule.ID))
		w := httptest.NewRecorder()
		s.taskInterceptToggleRule(w, r)
		return w.Code
	}
	if toggle(other) != http.StatusNotFound || toggle(owner) != http.StatusOK {
		t.Fatal("ownership or toggle result")
	}
	var enabled bool
	if err := pg.QueryRow(`SELECT enabled FROM task_intercept_rules WHERE id=$1`, rule.ID).Scan(&enabled); err != nil || enabled {
		t.Fatal(enabled, err)
	}
	tx, err := pg.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM task_intercept_rules WHERE id=$1`, rule.ID); err != nil {
		t.Fatal(err)
	}
	done := make(chan int, 1)
	go func() { done <- toggle(owner) }()
	// The update must be waiting on this delete before the transaction commits.
	deadline := time.Now().Add(5 * time.Second)
	for {
		var blocked bool
		if err := tx.QueryRow(`SELECT EXISTS (
			SELECT 1 FROM pg_locks WHERE NOT granted
			AND pg_backend_pid()=ANY(pg_blocking_pids(pid))
		)`).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("toggle never waited on the uncommitted delete")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if <-done != http.StatusNotFound || toggle(owner) != http.StatusNotFound {
		t.Fatal("deleted rule reported success")
	}
}
