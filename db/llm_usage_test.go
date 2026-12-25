package db

import (
	"strconv"
	"testing"
)

func TestTaskLLMTokenTotalUsesInputAndOutputWithoutDoubleCountingCache(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}

	task, err := d.CreateTask("usage ledger", "budget", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID := strconv.FormatInt(task.ID, 10)
	defer func() {
		if _, err := d.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, taskID); err != nil {
			t.Errorf("delete test usage rows: %v", err)
		}
		if err := d.DeleteTask(task.ID); err != nil {
			t.Errorf("delete test task: %v", err)
		}
	}()

	for _, usage := range []*LLMUsage{
		{TaskID: taskID, InputTokens: 12, OutputTokens: 5, CacheRead: 10, CacheWrite: 2, Status: "ok"},
		{TaskID: taskID, InputTokens: 7, OutputTokens: 3, CacheRead: 4, Status: "error"},
	} {
		if err := d.InsertLLMUsage(usage); err != nil {
			t.Fatal(err)
		}
	}
	for _, usage := range []*LLMUsage{
		{TaskID: taskID, InputTokens: -1, OutputTokens: 4},
		{TaskID: taskID, InputTokens: 5, OutputTokens: -2},
	} {
		if err := d.InsertLLMUsage(usage); err == nil {
			t.Fatal("negative usage was accepted")
		}
	}

	total, err := d.TaskLLMTokenTotal(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if total != 27 {
		t.Fatalf("unexpected token total: got %d, want 27", total)
	}
	totals, err := d.TaskLLMTokenTotalsContext(t.Context(), []string{taskID, "unmetered"})
	if err != nil || len(totals) != 1 || totals[taskID] != total || totals["unmetered"] != 0 {
		t.Fatalf("批量核账与单任务用量不一致: %v, %v", totals, err)
	}
	usage, err := d.TaskLLMTokenUsage(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if usage.InputTokens != 19 || usage.OutputTokens != 8 || usage.CacheReadTokens != 14 || usage.CacheWriteTokens != 2 {
		t.Fatalf("unexpected token breakdown: %+v", usage)
	}
}

func TestTaskTokenBudgetCommitsReviewWithUsage(t *testing.T) {
	d := notifyTestDB(t)
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	// 只让当前连接的合成账本拒绝一笔写入，验证任务标记也随之回滚。
	d.SetMaxOpenConns(1)
	if _, err := d.Exec(`CREATE TEMP TABLE llm_usage
		(LIKE public.llm_usage INCLUDING DEFAULTS, CHECK (input_tokens <> 7))`); err != nil {
		t.Fatal(err)
	}
	create := func(limit int64) string {
		task, err := d.CreateTaskWithOptions("合成核量任务", "核对中断的用量", TaskCreateOptions{TokenLimit: limit})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := d.DeleteTask(task.ID); err != nil {
				t.Errorf("清理核量任务失败: %v", err)
			}
		})
		return strconv.FormatInt(task.ID, 10)
	}
	limited, unlimited := create(10), create(0)
	check := func(wantLimited, wantUnlimited TaskTokenBudget) {
		t.Helper()
		got, err := d.TaskTokenBudgetsContext(t.Context(), []string{limited, unlimited})
		if err != nil || len(got) != 2 || got[limited] != wantLimited || got[unlimited] != wantUnlimited {
			t.Fatalf("额度快照不符: got=%v err=%v", got, err)
		}
	}
	if err := d.InsertLLMUsage(&LLMUsage{TaskID: limited, InputTokens: 7, ReviewPending: true}); err == nil {
		t.Fatal("未触发预期的账本写入失败")
	}
	check(TaskTokenBudget{}, TaskTokenBudget{})
	for _, id := range []string{limited, unlimited} {
		if err := d.InsertLLMUsage(&LLMUsage{TaskID: id, InputTokens: 3, ReviewPending: true}); err != nil {
			t.Fatal(err)
		}
	}
	check(TaskTokenBudget{Used: 3, ReviewPending: true}, TaskTokenBudget{Used: 3})
}

func TestTaskLLMTokenTotalIgnoresLegacyReservations(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("token reservation", "settlement recovery", TaskCreateOptions{TokenLimit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	taskID := strconv.FormatInt(task.ID, 10)
	t.Cleanup(func() {
		if _, err := d.Exec(`DELETE FROM task_llm_usage_reservations WHERE task_id=$1`, taskID); err != nil {
			t.Errorf("delete test reservations: %v", err)
		}
		if _, err := d.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, taskID); err != nil {
			t.Errorf("delete test usage: %v", err)
		}
		if err := d.DeleteTask(task.ID); err != nil {
			t.Errorf("delete test task: %v", err)
		}
	})
	if err := d.InsertLLMUsage(&LLMUsage{TaskID: taskID, InputTokens: 150, OutputTokens: 50, Status: "ok"}); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	first, err := d.BeginTaskLLMUsageReservation(ctx, taskID, 800)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.BeginTaskLLMUsageReservation(ctx, taskID, 800); err == nil {
		t.Fatal("a task admitted two simultaneous token reservations")
	}
	if err := d.SettleTaskLLMUsageReservation(ctx, first, &LLMUsage{TaskID: taskID, InputTokens: 30, OutputTokens: 20, Status: "ok"}, true); err != nil {
		t.Fatal(err)
	}
	if total, err := d.TaskLLMTokenTotalContext(ctx, taskID); err != nil || total != 250 {
		t.Fatalf("settled usage total=%d err=%v, want 250", total, err)
	}
	if reserved, err := d.TaskLLMTokenReservationTotal(ctx, taskID); err != nil || reserved != 0 {
		t.Fatalf("settled uncertain reserve=%d err=%v, want 0", reserved, err)
	}

	partial, err := d.BeginTaskLLMUsageReservation(ctx, taskID, 750)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SettleTaskLLMUsageReservation(ctx, partial, &LLMUsage{TaskID: taskID, InputTokens: 100, Status: "ok"}, false); err != nil {
		t.Fatal(err)
	}
	if total, err := d.TaskLLMTokenTotalContext(ctx, taskID); err != nil || total != 350 {
		t.Fatalf("partial actual usage total=%d err=%v, want 350 regardless of reserve", total, err)
	}
	if reserved, err := d.TaskLLMTokenReservationTotal(ctx, taskID); err != nil || reserved != 650 {
		t.Fatalf("partial usage reserve=%d err=%v, want 650", reserved, err)
	}

	crashed, err := d.BeginTaskLLMUsageReservation(ctx, taskID, 500)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.RecoverTaskLLMUsageReservation(ctx, taskID); err != nil {
		t.Fatal(err)
	}
	if total, err := d.TaskLLMTokenTotalContext(ctx, taskID); err != nil || total != 350 {
		t.Fatalf("recovered actual usage total=%d err=%v, want 350 regardless of reserve", total, err)
	}
	if reserved, err := d.TaskLLMTokenReservationTotal(ctx, taskID); err != nil || reserved != 1150 {
		t.Fatalf("recovered reserve=%d err=%v, want 1150", reserved, err)
	}
	if err := d.SettleTaskLLMUsageReservation(ctx, crashed, &LLMUsage{TaskID: taskID, InputTokens: 10, OutputTokens: 10, Status: "ok"}, true); err != nil {
		t.Fatal(err)
	}
	if total, err := d.TaskLLMTokenTotalContext(ctx, taskID); err != nil || total != 370 {
		t.Fatalf("late recorded usage total=%d err=%v, want 370", total, err)
	}
}
