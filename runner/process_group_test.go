package runner

import (
	"context"
	"testing"
	"time"
)

func TestRunnerStopsTimedOutCommand(t *testing.T) {
	signer, handler, _ := newRunnerTestServer(t)
	capability, err := signer.IssueCommand(12, 34, CommandRequest{Command: "sleep 2", TimeoutMS: 20}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	result, err := handler.runCommand(context.Background(), mustVerifyCapability(t, handler, capability), CommandRequest{Command: "sleep 2", TimeoutMS: 20})
	if err != nil {
		t.Fatal(err)
	}
	if !result.TimedOut {
		t.Fatalf("command result=%+v, want timeout", result)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("timed out command returned too late: %s", elapsed)
	}
}

func mustVerifyCapability(t *testing.T, server *Server, capability string) Capability {
	t.Helper()
	claim, err := verifyCapability(server.publicKey, capability, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return claim
}
