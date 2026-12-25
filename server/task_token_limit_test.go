package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/llmrec"
	"github.com/wpsec/ARTEX-local/notify"
)

func TestTaskTokenUsageUnavailablePausesInMemory(t *testing.T) {
	task := &Task{ID: "17", TokenLimit: 10, Status: "running"}
	m := &Manager{tasks: map[string]*Task{task.ID: task}}
	s := &Server{
		m: m, engine: NewEngine(m),
		chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{},
	}

	s.taskTokenUsageRecorded(task.ID, errors.New("usage ledger unavailable"))

	if !task.lifecycleSnapshot().Paused || !s.engine.IsPaused(task.ID) {
		t.Fatal("task kept running when Token usage could not be verified")
	}
}

func TestValidTaskTokenLimitMatchesJavaScriptIntegerRange(t *testing.T) {
	tests := []struct {
		name  string
		limit int64
		want  bool
	}{
		{name: "unlimited", limit: 0, want: true},
		{name: "positive", limit: 1, want: true},
		{name: "maximum exact integer", limit: maxExactTaskTokens, want: true},
		{name: "negative", limit: -1, want: false},
		{name: "above maximum exact integer", limit: maxExactTaskTokens + 1, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := validTaskTokenLimit(tt.limit); got != tt.want {
				t.Fatalf("validTaskTokenLimit(%d)=%t want %t", tt.limit, got, tt.want)
			}
		})
	}
}

func TestTaskTokenBudgetUsesOnlyRecordedUsageAndKeepsRequestUnchanged(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{
		m: m, engine: NewEngine(m), ctx: ctx, cancel: cancel,
		chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{},
	}
	s.lifecycleMu.Lock()
	s.closing = true
	s.lifecycleMu.Unlock()
	defer m.Close()
	defer s.Close()

	request := llm.CompletionRequest{
		System: []string{"system prompt"}, Messages: []llm.Message{llm.UserText(strings.Repeat("request text ", 4096))},
		MaxTokens: 512,
	}
	task, err := m.CreateTaskWithOptions("token budget accounting", "count only recorded usage", db.TaskCreateOptions{TokenLimit: 1})
	if err != nil {
		t.Fatal(err)
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := m.pg.Exec(`DELETE FROM notification_events WHERE snapshot->>'task_id'=$1`, task.ID); err != nil {
			t.Errorf("delete task notification: %v", err)
		}
		if _, err := m.pg.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, task.ID); err != nil {
			t.Errorf("delete task usage: %v", err)
		}
		if err := m.pg.DeleteTask(taskID); err != nil {
			t.Errorf("delete task: %v", err)
		}
	}()

	release, err := s.admitTaskTokenCall(ctx, task.ID, &request)
	if err != nil || release == nil {
		t.Fatalf("admission release=%v err=%v, want call admitted below the actual-use limit", release != nil, err)
	}
	release()
	if request.MaxTokens != 512 {
		t.Fatalf("admission changed the request: MaxTokens=%d", request.MaxTokens)
	}
	if err := m.pg.InsertLLMUsage(&db.LLMUsage{TaskID: task.ID, ExplorationID: task.ExpID, InputTokens: 3, OutputTokens: 2, Status: "ok"}); err != nil {
		t.Fatal(err)
	}
	s.taskTokenUsageRecorded(task.ID, nil)
	current, exists := m.Task(task.ID)
	if !exists || !current.lifecycleSnapshot().Paused {
		t.Fatalf("task was not paused after actual usage exceeded the limit: task=%+v", current)
	}
	if total, err := m.pg.TaskLLMTokenTotal(task.ID); err != nil || total != 5 {
		t.Fatalf("actual usage total=%d err=%v, want 5", total, err)
	}
}

func TestTaskTokenBudgetPausesAndCreatesAlertAtLimit(t *testing.T) {
	testTaskTokenBudgetPause(t, nil)
}

func TestTaskTokenBudgetKeepsPauseWhenSandboxFreezeFails(t *testing.T) {
	testTaskTokenBudgetPause(t, errors.New("模拟沙箱冻结失败"))
}

func testTaskTokenBudgetPause(t *testing.T, freezeErr error) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	runnerLifecycle := &taskRunnerLifecycleFake{err: freezeErr}
	s := &Server{
		m: m, engine: NewEngine(m), ctx: ctx, cancel: cancel,
		chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{},
		workerCommandRunner: &dedicatedTaskRunnerLifecycleFake{taskRunnerLifecycleFake: runnerLifecycle},
	}
	s.lifecycleMu.Lock()
	s.closing = true
	s.lifecycleMu.Unlock()
	defer m.Close()
	defer s.Close()

	previous := m.AntiHoneypotEnabled()
	if err := m.pg.SetBool(settingAntiHoneypotEnabled, true); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := m.pg.SetBool(settingAntiHoneypotEnabled, previous); err != nil {
			t.Errorf("恢复测试前的隔离设置失败: %v", err)
		}
	}()
	antiHoneypotEnabled := true
	task, err := m.CreateTaskWithOptions("token budget", "pause at limit", db.TaskCreateOptions{
		TokenLimit: 5, AntiHoneypotEnabledOverride: &antiHoneypotEnabled,
	})
	if err != nil {
		t.Fatal(err)
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := m.pg.Exec(`DELETE FROM notification_events WHERE snapshot->>'task_id'=$1`, task.ID); err != nil {
			t.Errorf("delete task notification: %v", err)
		}
		if _, err := m.pg.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, task.ID); err != nil {
			t.Errorf("delete task usage: %v", err)
		}
		if err := m.pg.DeleteTask(taskID); err != nil {
			t.Errorf("delete task: %v", err)
		}
	}()

	for _, usage := range []*db.LLMUsage{
		{TaskID: task.ID, ExplorationID: task.ExpID, InputTokens: 2, OutputTokens: 2, CacheRead: 2, Status: "ok"},
		{TaskID: task.ID, ExplorationID: task.ExpID, InputTokens: 1, CacheRead: 1, Status: "ok"},
	} {
		if err := m.pg.InsertLLMUsage(usage); err != nil {
			t.Fatal(err)
		}
		if total, err := m.pg.TaskLLMTokenTotal(task.ID); err != nil {
			t.Fatal(err)
		} else if usage.OutputTokens == 2 && total >= task.TokenLimit {
			t.Fatalf("cache tokens were counted twice: total=%d limit=%d task=%d", total, task.TokenLimit, taskID)
		}
		s.taskTokenUsageRecorded(task.ID, nil)
	}

	current, exists := m.Task(task.ID)
	if !exists || !current.lifecycleSnapshot().Paused {
		t.Fatalf("task was not paused at token limit: task=%+v", current)
	}
	if runnerLifecycle.pausedTaskID != taskID {
		t.Fatalf("sandbox runner pause task id=%d, want %d", runnerLifecycle.pausedTaskID, taskID)
	}
	if freezeErr != nil {
		if !s.engine.IsPaused(task.ID) || s.resolvedTaskStatus(current) != "sandbox_lifecycle_error" {
			t.Fatal("冻结失败时必须暂停任务调度并显示沙箱异常")
		}
		if _, err := s.applyTaskControl(current, "resume"); err == nil || !strings.Contains(err.Error(), "沙箱状态异常") || runnerLifecycle.resumedTaskID != 0 {
			t.Fatalf("冻结失败应优先拦截恢复请求: %v", err)
		}
		runnerLifecycle.err = nil
		runnerLifecycle.pausedTaskID = 0
		if _, err := s.applyTaskControl(current, "pause"); err != nil || runnerLifecycle.pausedTaskID != taskID {
			t.Fatalf("重试暂停未重新请求冻结: %v", err)
		}
		if _, err := s.applyTaskControl(current, "resume"); !errors.Is(err, errTaskTokenLimitReached) || runnerLifecycle.resumedTaskID != 0 {
			t.Fatalf("重试冻结成功后额度仍已耗尽，不得尝试解冻: %v", err)
		}
		if err := s.checkTaskTokenBudget(task.ID, nil); !errors.Is(err, errTaskTokenLimitReached) {
			t.Fatalf("重试冻结后应继续拦截模型请求: %v", err)
		}
	}
	if got := current.lifecycleSnapshot().SandboxError; got != "" {
		t.Fatalf("successful sandbox pause retained lifecycle error %q", got)
	}
	var eventKind, summary string
	var count int
	if err := m.pg.QueryRow(`SELECT kind, snapshot->>'summary', count(*) OVER () FROM notification_events
WHERE snapshot->>'task_id'=$1 AND snapshot->>'llm_error_kind'='token_limit_reached'`, task.ID).Scan(&eventKind, &summary, &count); err != nil {
		t.Fatalf("read token-limit notification: %v", err)
	}
	if count != 1 || eventKind != notify.EventTaskLLMError || !strings.Contains(summary, "核对沙箱冻结状态") {
		t.Fatalf("额度暂停应只生成一次含沙箱提示的通知: kind=%q count=%d", eventKind, count)
	}

	req := httptest.NewRequest(http.MethodPut, "/", strings.NewReader(`{"revision":0,"window":{"end":"08:00","time_zone":"UTC"}}`))
	req.SetPathValue("id", task.ID)
	response := httptest.NewRecorder()
	s.updateTaskRunWindow(response, req)
	if response.Code != http.StatusOK || !task.lifecycleSnapshot().Paused || task.windowSnapshot().revision != 1 {
		t.Fatalf("调整定时安排应保存新版本并保留额度暂停，状态码 %d", response.Code)
	}
	persisted, err := m.pg.GetTask(taskID)
	if err != nil || persisted == nil || !persisted.Paused || persisted.Queued || persisted.TokenPauseKind != "token_limit_reached" {
		t.Fatalf("更新定时安排后数据库应保留暂停状态: %v", err)
	}
}

func TestTaskTokenBudgetRestoreWithoutLedger(t *testing.T) {
	s := &Server{m: &Manager{}}
	for _, status := range []string{"running", "stopping", "stopped", "done", "failed", "timeout"} {
		task := &Task{ID: "17", TokenLimit: 10, Status: status, Queued: true, QueuedAt: 42}
		s.restoreTaskTokenBudgets([]*Task{task})
		state := task.lifecycleSnapshot()
		if status == "running" {
			if !state.Paused || state.Queued || state.QueuedAt != 0 {
				t.Fatal("用量无法核实时应在本地暂停并退出队列")
			}
		} else if state.Paused || !state.Queued || state.QueuedAt != 42 {
			t.Errorf("重启核账不应改变 %s 任务状态", status)
		}
	}
}

func newTokenPauseFixture(t *testing.T) (*Server, *Task) {
	t.Helper()
	if _, _, err := db.DSN(); err != nil {
		t.Skip("requires a PostgreSQL fixture")
	}
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Errorf("关闭测试库失败: %v", err)
		}
	})
	s := newAdmissionTestServer(t, m, func(*Task) bool { return false })
	isolated := false
	task, err := m.CreateTaskWithOptions("只读问答", "暂停后记账", db.TaskCreateOptions{TokenLimit: 5, AntiHoneypotEnabledOverride: &isolated})
	if err != nil {
		t.Fatal(err)
	}
	id := mustTaskID(t, task.ID)
	t.Cleanup(func() {
		if _, err := m.pg.Exec(`DELETE FROM notification_events WHERE snapshot->>'task_id'=$1`, task.ID); err != nil {
			t.Errorf("清理通知失败: %v", err)
		}
		if _, err := m.pg.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, task.ID); err != nil {
			t.Errorf("清理用量失败: %v", err)
		}
		if err := m.pg.DeleteTask(id); err != nil {
			t.Errorf("清理任务失败: %v", err)
		}
	})
	t.Cleanup(s.Close)
	return s, task
}

func TestTaskTokenUsageIncompleteSurvivesObserverInterruption(t *testing.T) {
	for _, tc := range []struct {
		name   string
		input  int
		paused bool
	}{
		{"已生成回复但只返回输入量", 2, false},
		{"普通暂停期间成功但无用量", 0, true},
		{"已知用量也达到上限", 5, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, task := newTokenPauseFixture(t)
			if tc.paused {
				if err := s.m.SetTaskPaused(task.ID, true); err != nil {
					t.Fatal(err)
				}
			}
			provider := &scriptedLLMProvider{events: []llm.StreamEvent{
				{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: tc.input}},
				{Type: llm.SETextDelta, Text: "合成回复"},
				{Type: llm.SEMessageStop},
			}}
			// 模拟账本已经提交，进程在执行自动暂停回调前退出。
			var observed error
			rec := llmrec.WrapWithUsageObserverAndAdmission(provider, s.m.pg, "fixture", "", "", "",
				func() bool { return false }, func(_ string, err error) { observed = err }, s.admitTaskTokenCall)
			ctx := llmrec.WithTaskID(t.Context(), task.ID)
			if tc.input == 0 {
				if _, _, _, err := rec.Complete(ctx, llm.CompletionRequest{}); err != nil {
					t.Fatal(err)
				}
			} else {
				for _, err := range rec.Stream(ctx, llm.CompletionRequest{}) {
					if err != nil {
						t.Fatal(err)
					}
				}
			}
			total, err := s.m.pg.TaskLLMTokenTotal(task.ID)
			if err != nil || total != int64(tc.input) || observed == nil || provider.calls != 1 {
				t.Fatalf("实际用量或回调不符: total=%d calls=%d observed=%v err=%v", total, provider.calls, observed, err)
			}
			m, err := NewManager(t.TempDir(), "")
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			restarted := newAdmissionTestServer(t, m, func(*Task) bool { return false })
			defer restarted.Close()
			m.LoadExisting()
			loaded, ok := m.Task(task.ID)
			if !ok {
				t.Fatal("重启后未找到测试任务")
			}
			restarted.restoreTaskTokenBudgets([]*Task{loaded})
			state := loaded.lifecycleSnapshot()
			if !state.Paused || state.Queued || !state.needsTokenUsageReview() {
				t.Fatalf("重启后应等待核量: paused=%t queued=%t reason=%q", state.Paused, state.Queued, state.TokenPauseKind)
			}
			if release, err := restarted.admitTaskTokenCall(ctx, task.ID, nil); !errors.Is(err, errTaskTokenUsageUnavailable) {
				if release != nil {
					release()
				}
				t.Fatalf("核量前模型调用未被拦截: %v", err)
			}
			restarted.restoreTaskTokenBudgets([]*Task{loaded})
			var events int
			if err := m.pg.QueryRow(`SELECT count(*) FROM notification_events WHERE snapshot->>'task_id'=$1
				AND snapshot->>'llm_error_kind'='token_usage_unavailable'`, task.ID).Scan(&events); err != nil || events != 1 {
				t.Fatalf("核量通知应仅有一条: count=%d err=%v", events, err)
			}
			if tc.input == 5 {
				if _, err := restarted.applyTaskControl(loaded, "resume"); !errors.Is(err, errTaskTokenLimitReached) {
					t.Fatalf("已知用量触顶后仍须先调额: %v", err)
				}
				if code, msg := restarted.savePausedTaskTokenLimit(t.Context(), task.ID, mustTaskID(t, task.ID), 5, 10); code != http.StatusOK {
					t.Fatal(msg)
				}
			}
			defer restoreConcurrencySetting(t, m)()
			if err := m.SetConcurrency(true, 1); err != nil {
				t.Fatal(err)
			}
			if _, err := restarted.applyTaskControl(loaded, "resume"); err != nil {
				t.Fatalf("核对并明确继续后不应再被旧标记拦截: %v", err)
			}
		})
	}
}

func TestTaskTokenUsageUnavailableBlocksWaitersUntilExplicitResume(t *testing.T) {
	s, task := newTokenPauseFixture(t)
	release, err := s.admitTaskTokenCall(t.Context(), task.ID, nil)
	if err != nil || release == nil {
		t.Fatalf("首个调用未获准: %v", err)
	}
	defer release()
	waiter := make(chan error, 1)
	go func() {
		next, err := s.admitTaskTokenCall(t.Context(), task.ID, nil)
		if next != nil {
			next()
		}
		waiter <- err
	}()
	waitForTokenGateWaiter(t, s, task.ID)
	s.taskTokenUsageRecorded(task.ID, errors.New("模型未返回用量"))
	release()
	select {
	case err := <-waiter:
		if !errors.Is(err, errTaskTokenUsageUnavailable) {
			t.Fatalf("排队请求未被拒绝: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("排队请求未退出")
	}
	id := mustTaskID(t, task.ID)
	if code, msg := s.savePausedTaskTokenLimit(t.Context(), task.ID, id, 5, 10); code != http.StatusOK {
		t.Fatal(msg)
	}
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(true, 1); err != nil {
		t.Fatal(err)
	}
	restarted := newAdmissionTestServer(t, m, func(*Task) bool { return false })
	defer restarted.Close()
	m.LoadExisting()
	loaded, ok := m.Task(task.ID)
	if !ok || taskDTO(loaded, "paused").TokenPauseKind != "token_usage_unavailable" {
		t.Fatal("调额并重启后应保留用量无法确认的原因")
	}
	req := httptest.NewRequest(http.MethodPut, "/", strings.NewReader(`{"revision":0,"window":{"end":"08:00","time_zone":"UTC"}}`))
	req.SetPathValue("id", task.ID)
	response := httptest.NewRecorder()
	restarted.updateTaskRunWindow(response, req)
	if response.Code != http.StatusOK || !loaded.lifecycleSnapshot().Paused {
		t.Fatalf("修改定时安排不应解除暂停: %d", response.Code)
	}
	if _, err := restarted.admitTask(loaded, "resume"); !errors.Is(err, errTaskTokenUsageUnavailable) {
		t.Fatalf("自动恢复未被拒绝: %v", err)
	}
	if _, err := restarted.admitTaskWhen(loaded, "resume", admissionWindowChange); !errors.Is(err, errTaskTokenUsageUnavailable) {
		t.Fatalf("保存定时安排后的并发恢复未被拒绝: %v", err)
	}
	if _, err := restarted.admitTaskTokenCall(t.Context(), task.ID, nil); !errors.Is(err, errTaskTokenUsageUnavailable) {
		t.Fatalf("重启后仍能请求模型: %v", err)
	}
	if _, err := restarted.applyTaskControl(loaded, "resume"); err != nil {
		t.Fatalf("明确继续后应恢复正常准入: %v", err)
	}
	persisted, err := m.pg.GetTask(id)
	if err != nil || persisted == nil || persisted.Paused || persisted.TokenPauseKind != "" || loaded.lifecycleSnapshot().TokenPauseKind != "" {
		t.Fatalf("继续后未清除暂停原因: %v", err)
	}
}

func TestTaskTokenBudgetAlreadyPausedStillNotifiesOnce(t *testing.T) {
	s, task := newTokenPauseFixture(t)
	m := s.m
	if err := m.ApplyTaskPause(task.ID); err != nil {
		t.Fatal(err)
	}
	release, err := s.admitTaskTokenCall(t.Context(), task.ID, nil)
	if err != nil || release == nil {
		t.Fatalf("普通暂停且余额充足时应允许只读问答: %v", err)
	}
	defer release()
	if err := m.pg.InsertLLMUsage(&db.LLMUsage{TaskID: task.ID, ExplorationID: task.ExpID, InputTokens: 3, OutputTokens: 2, Status: "ok"}); err != nil {
		t.Fatal(err)
	}
	s.taskTokenUsageRecorded(task.ID, nil)
	release()
	for range 2 {
		if _, err := s.admitTaskTokenCall(t.Context(), task.ID, nil); !errors.Is(err, errTaskTokenLimitReached) {
			t.Fatalf("用量触顶后仍允许模型请求: %v", err)
		}
	}
	var events int
	if err := m.pg.QueryRow(`SELECT count(*) FROM notification_events WHERE snapshot->>'task_id'=$1
		AND snapshot->>'llm_error_kind'='token_limit_reached'`, task.ID).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if events != 1 || !task.lifecycleSnapshot().Paused {
		t.Fatalf("应保持暂停并且仅产生一次触顶通知，实际 %d 次", events)
	}
}

func TestTaskTokenBudgetReconcilesRecordedUsageOnRestart(t *testing.T) {
	dir := t.TempDir()
	m, err := NewManager(dir, "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	// 模拟用量已经提交，但进程尚未来得及执行记账回调。
	cases := []struct {
		name      string
		limit     int64
		queued    bool
		paused    bool
		legacy    bool
		previous  bool
		wantPause bool
		id        string
	}{
		{name: "刚好触顶", limit: 5, wantPause: true},
		{name: "排队期间超额", limit: 4, queued: true, wantPause: true},
		{name: "只读问答触顶后重启", limit: 5, paused: true, wantPause: true},
		{name: "普通暂停仍有余额", limit: 6, paused: true},
		{name: "旧版本已发触顶通知", limit: 5, paused: true, legacy: true, wantPause: true},
		{name: "调额后只读问答再次触顶", limit: 5, paused: true, previous: true, wantPause: true},
		{name: "还有一个 Token", limit: 6, queued: true},
		{name: "不限额", queued: true},
	}
	for i := range cases {
		tc := &cases[i]
		task, err := m.pg.CreateTaskWithOptions(tc.name, "重启核账", db.TaskCreateOptions{TokenLimit: tc.limit})
		if err != nil {
			t.Fatal(err)
		}
		tc.id = strconv.FormatInt(task.ID, 10)
		defer func() {
			if _, err := m.pg.Exec(`DELETE FROM notification_events WHERE snapshot->>'task_id'=$1`, tc.id); err != nil {
				t.Errorf("清理测试通知失败: %v", err)
			}
			if _, err := m.pg.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, tc.id); err != nil {
				t.Errorf("清理测试用量失败: %v", err)
			}
			if err := m.pg.DeleteTask(task.ID); err != nil {
				t.Errorf("清理测试任务失败: %v", err)
			}
		}()
		if tc.queued {
			if err := m.pg.Enqueue(task.ID, "bootstrap"); err != nil {
				t.Fatal(err)
			}
		}
		if tc.paused {
			if err := m.pg.SetPaused(task.ID, true); err != nil {
				t.Fatal(err)
			}
		}
		if err := m.pg.InsertLLMUsage(&db.LLMUsage{TaskID: tc.id, ExplorationID: task.ExplorationID,
			InputTokens: 3, OutputTokens: 2, CacheRead: 2, Status: "ok"}); err != nil {
			t.Fatal(err)
		}
		if tc.legacy || tc.previous {
			if _, err := m.pg.Exec(`INSERT INTO notification_events(kind, snapshot, created_at)
				VALUES ($1, jsonb_build_object('task_id', $2::bigint, 'llm_error_kind', 'token_limit_reached'),
				CASE WHEN $3 THEN now()-interval '1 hour' ELSE now() END)`, notify.EventTaskLLMError, task.ID, tc.previous); err != nil {
				t.Fatal(err)
			}
		}
	}

	for attempt := 1; attempt <= 2; attempt++ {
		t.Run("启动"+strconv.Itoa(attempt), func(t *testing.T) {
			reloaded, err := NewManager(dir, "")
			if err != nil {
				t.Fatal(err)
			}
			defer reloaded.Close()
			s := newAdmissionTestServer(t, reloaded, func(*Task) bool { return false })
			defer s.Close()
			s.restoreTaskRuntimes()
			for _, tc := range cases {
				task, ok := reloaded.Task(tc.id)
				if !ok {
					t.Fatalf("%s 未加载", tc.name)
				}
				state := task.lifecycleSnapshot()
				wantQueued := tc.queued && !tc.wantPause
				if state.Paused != (tc.paused || tc.wantPause) || state.Queued != wantQueued || !s.engine.IsPaused(tc.id) {
					t.Errorf("%s 恢复后 paused=%t queued=%t enginePaused=%t", tc.name, state.Paused, state.Queued, s.engine.IsPaused(tc.id))
				}
				if (state.TokenPauseKind == "token_limit_reached") != tc.wantPause {
					t.Errorf("%s 暂停原因不符，实际 %q", tc.name, state.TokenPauseKind)
				}
				var events int
				if err := m.pg.QueryRow(`SELECT count(*) FROM notification_events
					WHERE snapshot->>'task_id'=$1 AND snapshot->>'llm_error_kind'='token_limit_reached'`, tc.id).Scan(&events); err != nil {
					t.Fatal(err)
				}
				wantEvents := 0
				if tc.wantPause {
					wantEvents++
				}
				if tc.previous {
					wantEvents++
				}
				if events != wantEvents {
					t.Errorf("%s 触顶事件数为 %d，期望 %d", tc.name, events, wantEvents)
				}
			}
		})
	}
}

func TestRaisePausedTaskTokenLimitRejectsInvalidOrStaleChanges(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	task, err := s.m.CreateTaskWithOptions("额度调整", "保留进度", db.TaskCreateOptions{TokenLimit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := s.m.DeleteTask(task.ID, DeleteTaskOptions{}); err != nil {
			t.Errorf("清理任务失败: %v", err)
		}
	}()
	path := "/api/tasks/" + task.ID + "/token-limit"
	valid := `{"expected_token_limit":1000,"token_limit":2500}`
	if res := request(http.MethodPut, path, valid); res.Code != http.StatusConflict {
		t.Fatalf("非暂停任务调额返回 %d", res.Code)
	}
	if err := s.m.ApplyTaskPause(task.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.InsertLLMUsage(&db.LLMUsage{TaskID: task.ID, ExplorationID: task.ExpID, InputTokens: 1100, Status: "ok"}); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{
		`{"token_limit":2000}`,
		`{"expected_token_limit":1000,"token_limit":0}`,
		`{"expected_token_limit":1000,"token_limit":999}`,
		`{"expected_token_limit":1000,"token_limit":1100}`,
		`{"expected_token_limit":1000,"token_limit":9007199254740992}`,
	} {
		if res := request(http.MethodPut, path, body); res.Code != http.StatusBadRequest {
			t.Fatalf("非法调整返回 %d", res.Code)
		}
	}
	if res := request(http.MethodPut, path, `{"expected_token_limit":1000,"token_limit":1101}`); res.Code != http.StatusOK {
		t.Fatalf("刚好高于实际用量的上限调整返回 %d", res.Code)
	}
	id, err := parseTaskID(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	// 另一个写入者已经改变持久化状态，本进程的任务快照还未刷新。
	if err := s.m.pg.SetStatus(id, "done"); err != nil {
		t.Fatal(err)
	}
	stale := `{"expected_token_limit":1101,"token_limit":2500}`
	if res := request(http.MethodPut, path, stale); res.Code != http.StatusConflict {
		t.Fatalf("过期调整返回 %d", res.Code)
	}
	stored, err := s.m.pg.GetTask(id)
	if err != nil || stored == nil || stored.TokenLimit != 1101 || task.currentTokenLimit() != 1101 {
		t.Fatalf("调额失败后原上限应保留: %v", err)
	}
}
