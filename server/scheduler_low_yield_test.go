package server

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wpsec/ARTEX-local/agent"
	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/notify"
)

func TestLowYieldRechecksSettingsAndRetriesFailedNotice(t *testing.T) {
	pg := openSandboxIntegrationDB(t)
	pg.SetMaxOpenConns(1)
	task, err := pg.CreateTaskWithOptions("合成任务", "验证通知事务", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := pg.DeleteTask(task.ID); err != nil {
			t.Errorf("clean task: %v", err)
		}
	})
	// The connection-local outbox initially refuses task-level notices.
	for _, stmt := range []string{
		"CREATE TEMP TABLE settings (LIKE public.settings INCLUDING ALL)",
		"CREATE TEMP TABLE scheduler_state (LIKE public.scheduler_state INCLUDING ALL)",
		"CREATE TEMP TABLE notification_events (kind text, finding_id bigint NOT NULL, snapshot jsonb)",
	} {
		if _, err := pg.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	if err := pg.SetSetting(settingLowYield, `{"minutes":30,"auto_pause":true}`); err != nil {
		t.Fatal(err)
	}
	before := readLowYieldSettings(pg)
	if err := pg.SetSetting(settingLowYield, `{"minutes":30,"auto_pause":false}`); err != nil {
		t.Fatal(err)
	}
	sc := &Scheduler{pg: pg}
	cutoff := time.Now().Add(time.Hour)
	if claimed, err := sc.recordLowYield(t.Context(), task.ID, cutoff, before); err != nil || claimed {
		t.Fatal("stale automatic pause configuration reached the outbox")
	}
	cfg := readLowYieldSettings(pg)
	if claimed, err := sc.recordLowYield(t.Context(), task.ID, cutoff, cfg); err == nil || claimed {
		t.Fatal("outbox failure was silently accepted")
	}
	var markers int
	if err := pg.QueryRow("SELECT count(*) FROM pg_temp.scheduler_state").Scan(&markers); err != nil || markers != 0 {
		t.Fatal("failed notification consumed the deduplication marker")
	}
	if _, err := pg.Exec("ALTER TABLE pg_temp.notification_events ALTER COLUMN finding_id DROP NOT NULL"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []bool{true, false} {
		if claimed, err := sc.recordLowYield(t.Context(), task.ID, cutoff, cfg); err != nil || claimed != want {
			t.Fatalf("claim after recovery = %v, want %v, err=%v", claimed, want, err)
		}
	}
	var notices int
	if err := pg.QueryRow("SELECT count(*) FROM pg_temp.notification_events").Scan(&notices); err != nil || notices != 1 {
		t.Fatal("expected exactly one notice after recovery")
	}
}

func TestLowYieldScheduler(t *testing.T) {
	s, task := newTokenPauseFixture(t)
	pg := s.m.pg
	id := mustTaskID(t, task.ID)
	previous, existed, err := pg.GetSetting(settingLowYield)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if existed {
			if err := pg.SetSetting(settingLowYield, previous); err != nil {
				t.Errorf("restore settings: %v", err)
			}
		} else if _, err := pg.Exec("DELETE FROM settings WHERE key=$1", settingLowYield); err != nil {
			t.Errorf("clean settings: %v", err)
		}
		if _, err := pg.Exec("DELETE FROM scheduler_state WHERE key=$1", "low_yield/"+task.ID); err != nil {
			t.Errorf("clean marker: %v", err)
		}
		if _, err := pg.Exec("DELETE FROM findings WHERE task_id=$1", id); err != nil {
			t.Errorf("clean findings: %v", err)
		}
	})
	set := func(value string) {
		t.Helper()
		if err := pg.SetSetting(settingLowYield, value); err != nil {
			t.Fatal(err)
		}
	}
	count := func(want int) {
		t.Helper()
		var n int
		var body string
		if err := pg.QueryRow(`SELECT count(*), COALESCE(string_agg(snapshot::text, ''),'')
			FROM notification_events WHERE kind=$1 AND snapshot->>'task_id'=$2 AND snapshot->>'llm_error_kind'=$3`,
			notify.EventTaskLLMError, task.ID, notify.LowYieldAlert).Scan(&n, &body); err != nil {
			t.Fatal(err)
		}
		if n != want || strings.Contains(body, task.Description) || strings.Contains(body, "private-fixture") {
			t.Fatalf("expected %d redacted notices, got %d", want, n)
		}
	}
	s.engine.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) {
		return new(agent.Planner), new(agent.Worker)
	})
	var start time.Time
	getStart := func() {
		t.Helper()
		if err := pg.QueryRow("SELECT updated_at FROM tasks WHERE id=$1", id).Scan(&start); err != nil {
			t.Fatal(err)
		}
	}
	getStart()
	check := func(minutes int) {
		newScheduler(s).checkLowYield(t.Context(), start.Add(time.Duration(minutes)*time.Minute))
	}
	set(`{"minutes":30,"auto_pause":true}`)
	check(90)
	count(0)
	s.engine.started.Store(task.ID, true)
	if err := s.m.SetTaskPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	check(90)
	count(0)
	if err := s.m.SetTaskPaused(task.ID, false); err != nil {
		t.Fatal(err)
	}
	getStart()
	if task.lifecycleSnapshot().Status != "created" || s.resolvedTaskStatus(task) != "running" {
		t.Fatal("expected a running task with an unchanged persisted status")
	}
	set(`{"minutes":0,"auto_pause":true}`)
	check(90)
	count(0)
	set(`{"minutes":30}`)
	check(29)
	count(0)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { check(30) })
	}
	wg.Wait()
	check(60)
	count(1)
	if task.lifecycleSnapshot().Paused {
		t.Fatal("notification alone paused task")
	}
	if _, err := pg.Exec(`INSERT INTO findings(task_id, name, created_at) VALUES ($1, 'private-fixture', $2)`,
		id, start.Add(61*time.Minute)); err != nil {
		t.Fatal(err)
	}
	set(`{"minutes":30,"auto_pause":true}`)
	check(90)
	count(1)
	execution := s.engine.execContextFor(s.ctx, task.ID)
	for range 8 {
		wg.Go(func() { check(91) })
	}
	wg.Wait()
	check(120)
	count(2)
	state := task.lifecycleSnapshot()
	runner := s.workerCommandRunner.(*dedicatedTaskRunnerLifecycleFake)
	if !state.Paused || state.TokenPauseKind != "" || !errors.Is(context.Cause(execution), errTaskLowYield) ||
		runner.pausedTaskID != id {
		t.Fatal("expected an ordinary task pause with a distinct cause and a Runner freeze")
	}
}
