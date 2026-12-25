package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/wpsec/ARTEX-local/agent"
	"github.com/wpsec/ARTEX-local/db"
)

func TestFindingReportRecoveryDoesNotClaimWhenReporterLLMUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Errorf("close Reporter recovery test manager: %v", err)
		}
	})

	task, err := m.CreateTask("Reporter 空队列测试", "验证无 LLM 时不消耗重试次数", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, err := parseTaskID(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if task.WorkspaceKey == "" {
		t.Fatal("new task has no persistent workspace key")
	}
	persistedTask, err := m.pg.GetTask(taskID)
	persistedKey := ""
	if persistedTask != nil {
		persistedKey = persistedTask.WorkspaceKey
	}
	if err != nil || persistedTask == nil || persistedKey != task.WorkspaceKey {
		t.Fatalf("persisted workspace key=%q err=%v, want %q", persistedKey, err, task.WorkspaceKey)
	}
	t.Cleanup(func() {
		if err := m.pg.DeleteTask(taskID); err != nil {
			t.Errorf("delete Reporter recovery task: %v", err)
		}
	})

	nodeID, err := task.Store.AddNode(db.KindFinding, map[string]any{"summary": "recovery fixture"}, 5, "confirmed", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := m.pg.AddFinding(taskID, nodeID, "report-recovery-test", "recovery fixture", db.SeverityHigh, "summary", "evidence", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{m: m}
	trigger := &db.AgentTrigger{AgentKey: "reporter"}
	if started, err := s.startManualReportRecoveries(context.Background(), trigger, taskID, 1); err != nil || started != 0 {
		t.Fatalf("empty recovery queue started=%d err=%v", started, err)
	}
	if _, err := m.pg.Exec(`INSERT INTO finding_report_recoveries(finding_id,task_id,node_id,evidence_version)
VALUES($1,$2,$3,0)`, findingID, taskID, nodeID); err != nil {
		t.Fatal(err)
	}

	for range 2 {
		started, err := s.startManualReportRecoveries(context.Background(), trigger, taskID, 1)
		if err != nil || started != 0 {
			t.Fatalf("start without Reporter LLM started=%d err=%v", started, err)
		}
	}
	var state string
	var attempts int
	if err := m.pg.QueryRowContext(context.Background(), `SELECT state,attempts FROM finding_report_recoveries WHERE finding_id=$1`, findingID).Scan(&state, &attempts); err != nil {
		t.Fatal(err)
	}
	if state != "pending" || attempts != 0 {
		t.Fatalf("recovery state=%q attempts=%d, want pending and 0", state, attempts)
	}
}

func TestManualReportRecoveryAllowed(t *testing.T) {
	cases := []struct {
		name string
		task Task
		want bool
	}{
		{name: "paused ordinary task", task: Task{ID: "24", Paused: true}, want: true},
		{name: "ordinary task still running", task: Task{ID: "24"}, want: false},
		{
			name: "paused scheduled task",
			task: Task{ID: "24", Paused: true, runWindow: taskRunWindowState{policy: &db.TaskRunWindow{}}},
			want: true,
		},
		{name: "terminal task", task: Task{ID: "24", Paused: true, Status: "done"}, want: false},
	}
	for index := range cases {
		tc := &cases[index]
		t.Run(tc.name, func(t *testing.T) {
			err := manualReportRecoveryAllowed(&tc.task)
			if (err == nil) != tc.want {
				t.Fatalf("manualReportRecoveryAllowed() error = %v, want allowed=%t", err, tc.want)
			}
		})
	}
}

func TestReportTriggerPauseLifecycle(t *testing.T) {
	for _, source := range []string{"manual", "window", "quota", "token", "goal-met"} {
		t.Run(source, func(t *testing.T) {
			s, task := newTokenPauseFixture(t)
			s.ctx, s.cancel = context.WithCancel(s.ctx)
			runner := &taskRunnerLifecycleFake{}
			s.workerCommandRunner = runner
			id := mustTaskID(t, task.ID)
			pg := s.m.pg
			s.triggerQ = make(map[string][]triggeredRun)
			s.triggerActive = make(map[string]int)
			s.triggerCfg = make(map[string]triggerBehavior)
			s.seedReporterAgent()
			reporter, err := pg.GetAgentByKey("reporter")
			if err != nil || reporter == nil {
				t.Fatalf("reporter unavailable: %v", err)
			}
			if err := pg.SetAgentTriggerBehavior("reporter", "serial", "none", 1); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				s.Close()
				if err := pg.SetAgentTriggerBehavior("reporter", reporter.TriggerRunMode, reporter.TriggerMergeMode, reporter.TriggerMaxParallel); err != nil {
					t.Error(err)
				}
			})
			if source == "window" {
				window := mustRunWindow(t, time.Now().UTC().Add(time.Hour).Format("15:04"))
				revision, err := pg.ReplaceTaskRunWindow(id, task.windowSnapshot().revision, window, false)
				if err != nil {
					t.Fatal(err)
				}
				task.replaceWindowPolicy(window, revision)
			}
			if err := s.m.ApplyTaskAdmission(task.ID, task.lifecycleSnapshot().Status, "running", false, "", false, false); err != nil {
				t.Fatal(err)
			}
			// Resume an already admitted task through the real control path, without
			// bootstrapping unrelated planner and worker loops in this fixture.
			if _, err := s.m.StampTaskFirstRun(task.ID); err != nil {
				t.Fatal(err)
			}
			s.engine.started.Store(task.ID, true)
			node, err := task.Store.AddNode(db.KindFinding, map[string]any{"summary": "fixture"}, 1, "confirmed", "test", nil)
			if err != nil {
				t.Fatal(err)
			}
			finding, err := pg.AddFinding(id, node, "fixture", "合成报告", db.SeverityLow, "summary", "evidence", "test", nil)
			if err != nil {
				t.Fatal(err)
			}
			// Hold a real chat turn at the provider boundary until the lifecycle cancels it.
			calls := make(chan context.Context, 8)
			release := make(chan struct{})
			setRetestProvider(s, retestProvider{complete: func(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
				select {
				case calls <- ctx:
				case <-ctx.Done():
				}
				select {
				case <-release:
					return llm.Message{}, "stop", llm.Usage{}, nil
				case <-ctx.Done():
					return llm.Message{}, "", llm.Usage{}, ctx.Err()
				}
			}})
			waitCall := func() context.Context {
				t.Helper()
				select {
				case ctx := <-calls:
					return ctx
				case <-time.After(5 * time.Second):
					t.Fatal("reporter did not reach provider")
					return nil
				}
			}
			start := func() bool {
				return s.StartTriggeredRun("reporter", "暂停回归", fmt.Sprintf("finding recorded: %d\n{}", node), id, true, "", "")
			}
			triggers, err := pg.ListEnabledTriggers()
			if err != nil || reporterRecoveryTrigger(triggers) == nil {
				t.Fatalf("reporter trigger unavailable: %v", err)
			}
			sc := newScheduler(s)
			dispatch := db.TriggerDispatch{
				AgentKey: "reporter", TaskID: id, TriggerID: reporterRecoveryTrigger(triggers).ID,
				DedupeKey: "pause-test:" + task.ID, Title: "暂停回归", Message: fmt.Sprintf("finding recorded: %d\n{}", node),
			}
			if n, err := pg.PersistTriggerDispatches(t.Context(), []db.TriggerDispatch{dispatch}, nil, nil); err != nil || n != 1 {
				t.Fatalf("persist dispatch: %d %v", n, err)
			}
			sc.dispatchTriggerRuns()
			active := waitCall()
			var judge context.Context
			if source != "goal-met" {
				if !s.StartTriggeredRun("judge", "暂停回归", "fixture", id, false, "", "") {
					t.Fatal("running task rejected judge")
				}
				judge = waitCall()
			}
			if !start() {
				t.Fatal("second trigger did not queue")
			}
			switch source {
			case "goal-met":
				if won, err := s.m.SetTaskStatusGuarded(task.ID, "done"); !won || err != nil {
					t.Fatalf("complete task: %v", err)
				}
				s.engine.cancelExec(task.ID, agent.AbortGoalMet)
				if active.Err() != nil {
					t.Fatal("worker completion cancelled the active report")
				}
				close(release)
				s.backgroundWG.Wait()
				if len(calls) != 1 {
					t.Fatalf("queued calls after completion=%d, want 1", len(calls))
				}
				return
			case "manual":
				if _, err := s.applyTaskControl(task, "pause"); err != nil {
					t.Fatal(err)
				}
			case "window":
				task.runWindowMu.Lock()
				task.runWindow.stopsAt = time.Now().Add(-time.Second)
				task.runWindowMu.Unlock()
				if !s.pauseOutsideRunWindows() {
					t.Fatal("window did not pause task")
				}
			case "quota":
				if !s.pauseTaskForLLM(task, "quota_exhausted") {
					t.Fatal("quota did not pause task")
				}
			case "token":
				if !s.pauseTaskForTokenLimit(task, "token_limit_reached", task.lifecycleSnapshot().TokenLimit) {
					t.Fatal("budget did not pause task")
				}
			}
			if active.Err() == nil || judge.Err() == nil || !task.lifecycleSnapshot().Paused || start() ||
				s.StartTriggeredRun("judge", "暂停回归", "fixture", id, false, "", "") {
				t.Fatal("pause did not cancel the current turn and reject new calls")
			}
			stored, err := pg.GetTask(id)
			if err != nil || stored == nil || !stored.Paused || runner.pausedTaskID != id || runner.closedTaskID != 0 {
				t.Fatalf("pause persistence or Runner freeze failed: %v", err)
			}
			s.backgroundWG.Wait()
			for range 2 {
				sc.dispatchTriggerRuns()
				sc.recoverIncompleteFindingReports(triggers)
			}
			var attempts int
			if err := pg.QueryRow("SELECT attempts FROM finding_report_recoveries WHERE finding_id=$1", finding).Scan(&attempts); err != nil || attempts != 0 {
				t.Fatalf("paused recovery attempts=%d err=%v", attempts, err)
			}
			s.queueMu.Lock()
			queued := len(s.triggerQ["reporter"])
			s.queueMu.Unlock()
			if queued != 0 || len(calls) != 0 {
				t.Fatalf("paused task retained %d triggers and made %d extra calls", queued, len(calls))
			}
			if source != "manual" && source != "window" {
				return
			}
			if source == "manual" {
				req := httptest.NewRequest(http.MethodPost, "/", nil)
				req.SetPathValue("id", task.ID)
				res := httptest.NewRecorder()
				s.writeTaskReports(res, req)
				var result taskReportRecoveryResult
				if res.Code != http.StatusAccepted || json.Unmarshal(res.Body.Bytes(), &result) != nil || result.Started != 1 {
					t.Fatalf("manual report status=%d started=%d", res.Code, result.Started)
				}
				active = waitCall()
				if _, err := s.applyTaskControl(task, "pause"); err != nil || active.Err() != nil || !task.lifecycleSnapshot().Paused {
					t.Fatalf("manual report disturbed by repeated pause: %v", err)
				}
			}
			if result, err := s.applyTaskControl(task, "resume"); err != nil || result.Status != "running" || runner.resumedTaskID != id || s.engine.IsPaused(task.ID) {
				t.Fatalf("resume status=%q err=%v", result.Status, err)
			}
			if err := pg.SetAgentTriggerBehavior("reporter", "parallel", "none", 2); err != nil {
				t.Fatal(err)
			}
			sc.dispatchTriggerRuns()
			sc.recoverIncompleteFindingReports(triggers)
			if source == "window" {
				active = waitCall()
			}
			// A long-running report may outlive its database lease. Another
			// poll must not start a second conversation for the same finding.
			if _, err := pg.Exec("UPDATE finding_report_recoveries SET next_attempt_at=now() WHERE finding_id=$1", finding); err != nil {
				t.Fatal(err)
			}
			sc.recoverIncompleteFindingReports(triggers)
			if err := pg.QueryRow("SELECT attempts FROM finding_report_recoveries WHERE finding_id=$1", finding).Scan(&attempts); err != nil || attempts != 1 {
				t.Fatalf("resumed attempts=%d err=%v", attempts, err)
			}
			if source == "window" {
				var version int64
				if err := pg.QueryRow("SELECT evidence_version FROM findings WHERE id=$1", finding).Scan(&version); err != nil {
					t.Fatal(err)
				}
				if n, err := pg.SetFindingReportsByNodeID(t.Context(), node, "fixture", "delivery", "", version); err != nil || n != 1 {
					t.Fatalf("save report fixture: %d %v", n, err)
				}
				close(release)
				s.backgroundWG.Wait()
				sc.recoverIncompleteFindingReports(triggers)
				var state string
				if err := pg.QueryRow("SELECT state FROM finding_report_recoveries WHERE finding_id=$1", finding).Scan(&state); err != nil || state != "complete" {
					t.Fatalf("recovery state=%q err=%v", state, err)
				}
			}
			if result, err := s.applyTaskControl(task, "stop"); err != nil || result.Status != "stopped" || active.Err() == nil {
				t.Fatalf("stop status=%s err=%v report error=%v", result.Status, err, active.Err())
			}
			s.backgroundWG.Wait()
			if len(calls) != 0 || start() {
				t.Fatal("duplicate call or trigger admitted after stop")
			}
		})
	}
}

func TestQueuedReporterDoesNotCrossExecutionContexts(t *testing.T) {
	s, task := newTokenPauseFixture(t)
	id := mustTaskID(t, task.ID)
	s.triggerQ = make(map[string][]triggeredRun)
	s.triggerActive = map[string]int{"reporter": 1}
	s.triggerCfg = make(map[string]triggerBehavior)
	s.chatAgent = agent.NewChatAgent(triggerUsageProvider{}, "test", s.m.dir, nil, 10000)
	s.seedReporterAgent()
	// Keep all slots occupied through a pause and resume without a Runner.
	s.triggerActive["reporter"] = s.readTriggerBehavior("reporter").limit()
	if !s.StartTriggeredRun("reporter", "old", "fixture", id, true, "", "") {
		t.Fatal("initial trigger rejected")
	}
	s.engine.Pause(task.ID, agent.AbortPausedByUser)
	s.engine.Resume(task)
	if !s.StartTriggeredRun("reporter", "new", "fixture", id, true, "", "") {
		t.Fatal("new execution rejected")
	}
	if q := s.triggerQ["reporter"]; len(q) != 1 || q[0].title != "new" {
		t.Fatalf("old trigger survived resume, queued=%d", len(q))
	}
}
