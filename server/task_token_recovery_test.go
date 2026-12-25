package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/notify"
)

func tokenRecoveryChannel(t *testing.T, pg *db.DB, taskID int64) (*fakeWebhook, int64) {
	t.Helper()
	t.Setenv(notify.AllowLocalTargetsEnv, "1")
	hook := newFakeWebhook(t)
	config, err := json.Marshal(map[string]string{"webhook": hook.URL})
	if err != nil {
		t.Fatal(err)
	}
	filter, err := json.Marshal(notify.Filter{TaskIDs: []int64{taskID}})
	if err != nil {
		t.Fatal(err)
	}
	id, err := pg.SaveNotificationChannel(t.Context(), &db.NotificationChannel{
		Name: "限额暂停补存测试", Kind: notify.KindDingTalk, Config: config, Filter: filter,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := pg.Exec("DELETE FROM notification_channels WHERE id=$1", id); err != nil {
			t.Errorf("清理临时通知渠道失败: %v", err)
		}
	})
	return hook, id
}

func TestTaskTokenPauseDeliveryAfterIdlePolls(t *testing.T) {
	for _, mode := range []string{db.NotifyModeRealtime, db.NotifyModeDigest} {
		for _, rate := range []int{1, 2} {
			t.Run(fmt.Sprintf("%s/%d", mode, rate), func(t *testing.T) {
				s, task := newTokenPauseFixture(t)
				pg, ctx := s.m.pg, t.Context()
				id := mustTaskID(t, task.ID)
				// 分派时只使用本连接的事件和本机接收端，避免影响测试库中的其他任务。
				pg.SetMaxOpenConns(1)
				if _, err := pg.Exec(`CREATE TEMP TABLE settings (LIKE public.settings INCLUDING ALL);
					CREATE TEMP TABLE notification_channels (LIKE public.notification_channels INCLUDING DEFAULTS);
					CREATE TEMP TABLE notification_deliveries (LIKE public.notification_deliveries INCLUDING DEFAULTS);
					CREATE TEMP TABLE notification_events (LIKE public.notification_events INCLUDING DEFAULTS);
					CREATE TEMP TABLE pending_token_pause_notifications (LIKE public.pending_token_pause_notifications INCLUDING DEFAULTS)`); err != nil {
					t.Fatal(err)
				}
				hook, channel := tokenRecoveryChannel(t, pg, id)
				if _, err := pg.Exec("UPDATE notification_channels SET mode=$1, rate_per_min=$2 WHERE id=$3", mode, rate, channel); err != nil {
					t.Fatal(err)
				}
				n := newNotifier(s)
				ch, err := pg.NotificationChannelByID(ctx, channel)
				if err != nil {
					t.Fatal(err)
				}
				now := time.Now()
				poll := func() {
					t.Helper()
					if _, _, err := pg.FanOutPendingEvents(ctx, notifyFanOutPerTick); err != nil {
						t.Fatal(err)
					}
					n.stepChannel(ctx, ch, "", now)
				}
				for range 3 {
					poll()
				}
				if err := pg.InsertLLMUsage(&db.LLMUsage{TaskID: task.ID, ExplorationID: task.ExpID, InputTokens: 5, Status: "ok"}); err != nil {
					t.Fatal(err)
				}
				s.taskTokenUsageRecorded(task.ID, nil)
				if state := task.lifecycleSnapshot(); !state.Paused || state.TokenPauseKind != "token_limit_reached" {
					t.Fatal("用量达到上限后应自动暂停")
				}
				poll()
				if got := hook.count(); got != 1 {
					t.Fatalf("三轮空轮询后首次触顶应在下一轮送达，实际收到 %d 条", got)
				}
				// 每轮只新增一条消息，未使用的额度应留给下一轮。
				for i := 1; i <= rate; i++ {
					if _, err := pg.Exec(`INSERT INTO notification_events(kind, snapshot)
						SELECT kind, snapshot FROM notification_events ORDER BY id LIMIT 1`); err != nil {
						t.Fatal(err)
					}
					poll()
					if got, want := hook.count(), min(i+1, rate); got != want {
						t.Fatalf("渠道每分钟 %d 条，第 %d 轮累计收到 %d 条，期望 %d 条", rate, i+1, got, want)
					}
				}
				var waiting int
				if err := pg.QueryRow("SELECT count(*) FROM notification_deliveries WHERE state='pending' AND attempts=0").Scan(&waiting); err != nil || waiting != 1 {
					t.Fatalf("限流等待的通知不应消耗重试次数，待发 %d 条，错误 %v", waiting, err)
				}
				now = now.Add(time.Minute)
				poll()
				poll()
				if got := hook.count(); got != rate+1 {
					t.Fatalf("额度补充后应只补发一次，累计收到 %d 条", got)
				}
			})
		}
	}
}

func TestTaskTokenPauseRecoversAfterWriteFailure(t *testing.T) {
	for _, tc := range []struct {
		name    string
		kind    string
		restore bool
	}{
		{"at_limit", "token_limit_reached", false},
		{"missing_usage", "token_usage_unavailable", false},
		{"on_startup", "token_limit_reached", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, task := newTokenPauseFixture(t)
			s.ctx, s.cancel = context.WithCancel(s.ctx)
			pg := s.m.pg
			id := mustTaskID(t, task.ID)
			hook, channel := tokenRecoveryChannel(t, pg, id)
			var recordErr error
			if tc.kind == "token_usage_unavailable" {
				recordErr = errors.New("模拟用量记录失败")
			} else if err := pg.InsertLLMUsage(&db.LLMUsage{TaskID: task.ID, ExplorationID: task.ExpID, InputTokens: 5, Status: "ok"}); err != nil {
				t.Fatal(err)
			}

			// 仅让当前测试连接拒绝写入，保留账本读取和任务状态查询。
			pg.SetMaxOpenConns(1)
			if _, err := pg.Exec("SET default_transaction_read_only = on"); err != nil {
				t.Fatal(err)
			}
			if tc.restore {
				s.restoreTaskTokenBudgets([]*Task{task})
			} else {
				s.taskTokenUsageRecorded(task.ID, recordErr)
			}
			before, err := pg.GetTask(id)
			if _, resetErr := pg.Exec("RESET default_transaction_read_only"); resetErr != nil {
				t.Fatal(resetErr)
			}
			if err != nil || before == nil || before.Paused {
				t.Fatalf("未能模拟暂停写入失败: %v", err)
			}
			if state := task.lifecycleSnapshot(); !state.Paused || state.Queued || state.TokenPauseKind != tc.kind {
				t.Fatal("写入失败后仍应立即在本地暂停并保留原因")
			}
			deadline := time.Now().Add(4 * time.Second)
			for {
				stored, err := pg.GetTask(id)
				if err != nil || stored == nil {
					t.Fatalf("查询任务失败: %v", err)
				}
				if stored.Paused && !stored.Queued && stored.TokenPauseKind == tc.kind {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("数据库恢复可写后没有自动补存暂停状态")
				}
				time.Sleep(25 * time.Millisecond)
			}
			s.taskTokenUsageRecorded(task.ID, recordErr)
			var events int
			if err := pg.QueryRow(`SELECT count(*) FROM notification_events
				WHERE snapshot->>'task_id'=$1 AND snapshot->>'llm_error_kind'=$2`, task.ID, tc.kind).Scan(&events); err != nil || events != 1 {
				t.Fatalf("自动补存后应只有一条对应原因的通知，实际 %d 条，错误 %v", events, err)
			}
			fixture := &notifyFixture{pg: pg, n: newNotifier(s)}
			for range 2 {
				fixture.deliver(t, channel, "")
			}
			if got := hook.count(); got != 1 {
				t.Fatalf("本地接收端应收到一条补发通知，实际 %d 条", got)
			}
		})
	}
}

func TestTaskTokenPauseNotificationAfterConcurrentCallbacks(t *testing.T) {
	for _, when := range []string{"direct", "while_archived", "after_restore"} {
		t.Run(when, func(t *testing.T) {
			testConcurrentTokenPauseDelivery(t, when)
		})
	}
}

func testConcurrentTokenPauseDelivery(t *testing.T, when string) {
	s, task := newTokenPauseFixture(t)
	pg := s.m.pg
	id := mustTaskID(t, task.ID)
	hook, channel := tokenRecoveryChannel(t, pg, id)
	if err := pg.InsertLLMUsage(&db.LLMUsage{TaskID: task.ID, ExplorationID: task.ExpID,
		InputTokens: 3, OutputTokens: 2, Status: "ok"}); err != nil {
		t.Fatal(err)
	}
	// 故障只作用于当前连接。任务和用量仍写入测试库，通知的两个写入路径均被拒绝。
	poolSize := pg.Stats().MaxOpenConnections
	pg.SetMaxOpenConns(1)
	if _, err := pg.Exec(`CREATE TEMP TABLE notification_events
		(LIKE public.notification_events INCLUDING DEFAULTS, CHECK (false));
		CREATE TEMP TABLE pending_token_pause_notifications
		(LIKE public.pending_token_pause_notifications INCLUDING DEFAULTS, CHECK (false))`); err != nil {
		t.Fatal(err)
	}
	var callbacks sync.WaitGroup
	start := make(chan struct{})
	for range 8 {
		callbacks.Go(func() {
			<-start
			s.taskTokenUsageRecorded(task.ID, nil)
		})
	}
	close(start)
	callbacks.Wait()
	checkPaused := func() {
		t.Helper()
		state := task.lifecycleSnapshot()
		stored, err := pg.GetTask(id)
		if err != nil || stored == nil || !stored.Paused || stored.Queued || stored.TokenPauseKind != "token_limit_reached" ||
			!state.Paused || state.Queued || state.TokenPauseKind != stored.TokenPauseKind {
			t.Fatalf("触顶后内存和数据库均应保持暂停且不排队: %v", err)
		}
	}
	checkPaused()
	fixture := &notifyFixture{pg: pg, n: newNotifier(s)}
	fixture.deliver(t, channel, "")
	if hook.count() != 0 {
		t.Fatal("通知表仍不可写时不应绕过持久化直接发送")
	}
	// 归档还原在证据事务中另取连接更新进度，故障注入结束后须恢复原连接池。
	pg.SetMaxIdleConns(0)
	pg.SetMaxOpenConns(poolSize)
	pg.SetMaxIdleConns(poolSize)
	if when != "direct" {
		job, err := pg.QueueTaskArchive(id)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.runOneTaskArchiveJobWithContext(t.Context()); err != nil {
			t.Fatal(err)
		}
		if when == "while_archived" {
			fixture.n = newNotifier(s)
			fixture.deliver(t, channel, "")
			if hook.count() != 1 {
				t.Fatal("任务归档期间也应补发一次暂停通知")
			}
		}
		if _, err := pg.QueueTaskArchiveRestore(job.ID); err != nil {
			t.Fatal(err)
		}
		if err := s.runOneTaskArchiveJobWithContext(t.Context()); err != nil {
			t.Fatal(err)
		}
		loaded, ok := s.m.Task(task.ID)
		if !ok {
			t.Fatal("归档还原没有恢复原任务")
		}
		task = loaded
	}
	for range 3 {
		fixture.n = newNotifier(s)
		fixture.deliver(t, channel, "")
	}
	checkPaused()
	if got := hook.count(); got != 1 {
		t.Fatalf("同一次触顶的多个回调应只发送一条通知，实际 %d 条", got)
	}
	body, err := json.Marshal(hook.last(t))
	if err != nil || !strings.Contains(string(body), "达到设置上限 0.000005M") {
		t.Fatalf("接收端没有收到本轮触顶额度: %v", err)
	}
}

func TestTaskTokenPauseRetryRespectsLaterChanges(t *testing.T) {
	s, task := newTokenPauseFixture(t)
	id := mustTaskID(t, task.ID)
	const kind = "token_limit_reached"
	if err := s.m.ApplyTaskPause(task.ID); err != nil {
		t.Fatal(err)
	}
	task.updateLifecycle(func(state *taskLifecycleState) { markTaskTokenPaused(state, kind) })
	if changed, err := s.m.pg.RaisePausedTaskTokenLimit(t.Context(), id, 5, 10); err != nil || !changed {
		t.Fatalf("模拟其他会话调额失败: %v", err)
	}
	if done, err := s.retryTokenPause(task, kind, 5, 5); !done || err != nil {
		t.Fatalf("过期额度的补写应结束: %v", err)
	}
	stored, err := s.m.pg.GetTask(id)
	if err != nil || stored == nil || !stored.Paused || stored.TokenLimit != 10 || stored.TokenPauseKind != "" {
		t.Fatalf("旧暂停不能覆盖数据库中的新额度: %v", err)
	}
	if err := s.m.SetTaskPaused(task.ID, false); err != nil {
		t.Fatal(err)
	}
	task.updateLifecycle(func(state *taskLifecycleState) { state.TokenLimit = 10 })
	if done, err := s.retryTokenPause(task, "token_usage_unavailable", 0, 10); !done || err != nil {
		t.Fatalf("用户已继续后旧补写应结束: %v", err)
	}
	stored, err = s.m.pg.GetTask(id)
	if err != nil || stored == nil || stored.Paused {
		t.Fatalf("旧补写不能重新暂停已继续的任务: %v", err)
	}
}

func TestTaskTokenPauseRetryPreservesReviewAfterRaise(t *testing.T) {
	s, task := newTokenPauseFixture(t)
	id := mustTaskID(t, task.ID)
	if err := s.m.ApplyTaskPause(task.ID); err != nil {
		t.Fatal(err)
	}
	const kind = "token_usage_unavailable"
	task.updateLifecycle(func(state *taskLifecycleState) { markTaskTokenPaused(state, kind) })
	if code, msg := s.savePausedTaskTokenLimit(t.Context(), task.ID, id, 5, 10); code != 200 {
		t.Fatal(msg)
	}
	if done, err := s.retryTokenPause(task, kind, 0, 5); !done || err != nil {
		t.Fatalf("调额后补存失败: %v", err)
	}
	stored, err := s.m.pg.GetTask(id)
	if err != nil || stored == nil || !stored.Paused || stored.TokenLimit != 10 || stored.TokenPauseKind != kind {
		t.Fatalf("调额后仍须保存待核对的暂停原因: %v", err)
	}
}

func TestTaskTokenPauseRetryStopsOnShutdown(t *testing.T) {
	s, task := newTokenPauseFixture(t)
	s.ctx, s.cancel = context.WithCancel(s.ctx)
	const kind = "token_usage_unavailable"
	task.updateLifecycle(func(state *taskLifecycleState) { markTaskTokenPaused(state, kind) })
	s.scheduleTokenPauseRetry(task, kind, 0, 5)
	s.Close()
	stored, err := s.m.pg.GetTask(mustTaskID(t, task.ID))
	if err != nil || stored == nil || stored.Paused {
		t.Fatalf("服务关闭应取消尚未执行的重试: %v", err)
	}
}
