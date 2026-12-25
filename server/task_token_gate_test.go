package server

import (
	"context"
	"errors"
	"runtime"
	"testing"
	"time"
)

func TestTaskTokenGateSerializesAndReleasesCanceledWaiters(t *testing.T) {
	s := &Server{}
	firstRelease, err := s.acquireTaskTokenGate(context.Background(), "task-1")
	if err != nil {
		t.Fatal(err)
	}

	waitCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	waitDone := make(chan error, 1)
	go func() {
		release, err := s.acquireTaskTokenGate(waitCtx, "task-1")
		if release != nil {
			release()
		}
		waitDone <- err
	}()

	waitForTokenGateWaiter(t, s, "task-1")
	cancel()
	select {
	case err := <-waitDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("waiter error=%v want context cancellation", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("canceled waiter did not leave the gate")
	}
	firstRelease()

	s.taskTokenGateMu.Lock()
	defer s.taskTokenGateMu.Unlock()
	if len(s.taskTokenGates) != 0 {
		t.Fatalf("task gate entries leaked after release: %d", len(s.taskTokenGates))
	}
}

func waitForTokenGateWaiter(t *testing.T, s *Server, taskID string) {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		s.taskTokenGateMu.Lock()
		entry := s.taskTokenGates[taskID]
		refs := 0
		if entry != nil {
			refs = entry.refs
		}
		s.taskTokenGateMu.Unlock()
		if refs == 2 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("waiter did not register on the task gate")
		default:
			runtime.Gosched()
		}
	}

}
