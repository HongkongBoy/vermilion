package db

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

func triggerDispatchTestDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close trigger dispatch database: %v", err)
		}
	})
	return d
}

func newTriggerDispatchFixture(t *testing.T, d *DB) int64 {
	t.Helper()
	trigger, err := d.CreateTrigger(&AgentTrigger{AgentKey: "trigger-dispatch-test-" + uuid.NewString(), Enabled: true, IntervalSec: 60})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.DeleteTrigger(trigger.ID); err != nil {
			t.Errorf("delete trigger dispatch fixture: %v", err)
		}
	})
	return trigger.ID
}

func TestTriggerDispatchPersistsStateClaimsAndConversationIdempotently(t *testing.T) {
	d := triggerDispatchTestDB(t)
	ctx := context.Background()
	triggerID := newTriggerDispatchFixture(t, d)
	stateKey := "trigger_dispatch_test_" + uuid.NewString()
	dispatch := TriggerDispatch{
		TriggerID: triggerID, DedupeKey: "finding:100", AgentKey: "trigger-dispatch-agent",
		Title: "finding 触发", Message: "处理已保存的 finding", TaskID: 8, Mergeable: true,
	}
	inserted, err := d.PersistTriggerDispatches(ctx, []TriggerDispatch{dispatch}, map[string]string{stateKey: "100"}, []int64{triggerID})
	if err != nil || inserted != 1 {
		t.Fatalf("persist dispatch inserted=%d err=%v", inserted, err)
	}
	if inserted, err = d.PersistTriggerDispatches(ctx, []TriggerDispatch{dispatch}, map[string]string{stateKey: "100"}, []int64{triggerID}); err != nil || inserted != 0 {
		t.Fatalf("dedupe dispatch inserted=%d err=%v", inserted, err)
	}
	if value, err := d.GetSchedState(stateKey); err != nil || value != "100" {
		t.Fatalf("scheduler watermark=%q err=%v", value, err)
	}

	claimed, err := d.ClaimTriggerDispatches(ctx, 10, time.Minute)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("first claim=%+v err=%v", claimed, err)
	}
	if second, err := d.ClaimTriggerDispatches(ctx, 10, time.Minute); err != nil || len(second) != 0 {
		t.Fatalf("unexpired lease claim=%+v err=%v", second, err)
	}
	// 模拟进程在内存队列接手前退出：sending 租约过期后，新进程必须能重领。
	if _, err := d.ExecContext(ctx, `UPDATE agent_trigger_dispatches
SET next_attempt_at=now()-interval '1 second' WHERE id=$1`, claimed[0].ID); err != nil {
		t.Fatal(err)
	}
	claimed, err = d.ClaimTriggerDispatches(ctx, 10, time.Minute)
	if err != nil || len(claimed) != 1 || claimed[0].Attempts != 2 {
		t.Fatalf("reclaimed dispatch=%+v err=%v", claimed, err)
	}

	conversation, created, err := d.CreateTriggeredConversation(ctx, dispatch.AgentKey, dispatch.Title, dispatch.Message, []int64{claimed[0].ID})
	if err != nil || !created {
		t.Fatalf("create triggered conversation=%+v created=%t err=%v", conversation, created, err)
	}
	t.Cleanup(func() {
		if err := d.DeleteConversation(conversation.ID); err != nil {
			t.Errorf("delete trigger conversation: %v", err)
		}
	})
	replayed, created, err := d.CreateTriggeredConversation(ctx, dispatch.AgentKey, dispatch.Title, dispatch.Message, []int64{claimed[0].ID})
	if err != nil || created || replayed.ID != conversation.ID {
		t.Fatalf("replay conversation=%+v created=%t err=%v", replayed, created, err)
	}
	var state string
	var conversationID int64
	if err := d.QueryRowContext(ctx, `SELECT state,conversation_id FROM agent_trigger_dispatches WHERE id=$1`, claimed[0].ID).Scan(&state, &conversationID); err != nil {
		t.Fatal(err)
	}
	if state != "delivered" || conversationID != conversation.ID {
		t.Fatalf("dispatch persisted as state=%q conversation=%d", state, conversationID)
	}
}

func TestTriggerDispatchClaimsOnlyReadyAgents(t *testing.T) {
	d := triggerDispatchTestDB(t)
	ctx := context.Background()
	triggerID := newTriggerDispatchFixture(t, d)
	readyAgent := "trigger-ready-" + uuid.NewString()
	waitingAgent := "trigger-waiting-" + uuid.NewString()
	dispatches := []TriggerDispatch{
		{TriggerID: triggerID, DedupeKey: "ready", AgentKey: readyAgent, Title: "ready", Message: "ready"},
		{TriggerID: triggerID, DedupeKey: "waiting", AgentKey: waitingAgent, Title: "waiting", Message: "waiting"},
	}
	if inserted, err := d.PersistTriggerDispatches(ctx, dispatches, nil, nil); err != nil || inserted != len(dispatches) {
		t.Fatalf("persist dispatches inserted=%d err=%v", inserted, err)
	}

	keys, err := d.PendingTriggerDispatchAgentKeys(ctx)
	if err != nil {
		t.Fatalf("pending agent keys=%v err=%v", keys, err)
	}
	seen := make(map[string]bool, len(keys))
	for _, key := range keys {
		seen[key] = true
	}
	if !seen[readyAgent] || !seen[waitingAgent] {
		t.Fatalf("pending agent keys=%v do not include both test agents", keys)
	}
	claimed, err := d.ClaimTriggerDispatchesForAgents(ctx, 10, time.Minute, []string{readyAgent, readyAgent})
	if err != nil || len(claimed) != 1 || claimed[0].AgentKey != readyAgent || claimed[0].Attempts != 1 {
		t.Fatalf("ready agent claim=%+v err=%v", claimed, err)
	}
	var state string
	var attempts int
	if err := d.QueryRowContext(ctx, `SELECT state,attempts FROM agent_trigger_dispatches
WHERE trigger_id=$1 AND dedupe_key='waiting'`, triggerID).Scan(&state, &attempts); err != nil {
		t.Fatal(err)
	}
	if state != "pending" || attempts != 0 {
		t.Fatalf("unready dispatch state=%q attempts=%d, want pending and 0", state, attempts)
	}

	claimed, err = d.ClaimTriggerDispatchesForAgents(ctx, 10, time.Minute, []string{waitingAgent})
	if err != nil || len(claimed) != 1 || claimed[0].AgentKey != waitingAgent || claimed[0].Attempts != 1 {
		t.Fatalf("waiting agent claim after readiness=%+v err=%v", claimed, err)
	}
}

func TestTriggerDispatchFailureDoesNotAdvanceWatermark(t *testing.T) {
	d := triggerDispatchTestDB(t)
	ctx := context.Background()
	stateKey := "trigger_dispatch_rollback_" + uuid.NewString()
	_, err := d.PersistTriggerDispatches(ctx, []TriggerDispatch{{
		TriggerID: -1, DedupeKey: "invalid", AgentKey: "trigger-dispatch-agent", Title: "invalid", Message: "invalid",
	}}, map[string]string{stateKey: "would-lose-event"}, nil)
	if err == nil {
		t.Fatal("persist with invalid trigger unexpectedly succeeded")
	}
	if value, err := d.GetSchedState(stateKey); err != nil || value != "" {
		t.Fatalf("failed dispatch advanced watermark=%q err=%v", value, err)
	}
}

func TestTriggerDispatchConcurrentClaimsDoNotOverlap(t *testing.T) {
	d := triggerDispatchTestDB(t)
	ctx := context.Background()
	triggerID := newTriggerDispatchFixture(t, d)
	dispatches := []TriggerDispatch{
		{TriggerID: triggerID, DedupeKey: "finding:201", AgentKey: "trigger-dispatch-agent", Title: "one", Message: "one"},
		{TriggerID: triggerID, DedupeKey: "finding:202", AgentKey: "trigger-dispatch-agent", Title: "two", Message: "two"},
	}
	if inserted, err := d.PersistTriggerDispatches(ctx, dispatches, nil, nil); err != nil || inserted != len(dispatches) {
		t.Fatalf("persist concurrent fixtures inserted=%d err=%v", inserted, err)
	}

	claims := make(chan []*TriggerDispatch, 2)
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			claim, err := d.ClaimTriggerDispatches(ctx, 2, time.Minute)
			if err != nil {
				errs <- err
				return
			}
			claims <- claim
		}()
	}
	wg.Wait()
	close(claims)
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	seen := map[int64]bool{}
	for claim := range claims {
		for _, dispatch := range claim {
			if seen[dispatch.ID] {
				t.Fatalf("dispatch %d was claimed twice", dispatch.ID)
			}
			seen[dispatch.ID] = true
		}
	}
	if len(seen) != len(dispatches) {
		t.Fatalf("claimed %d dispatches, want %d", len(seen), len(dispatches))
	}
}
