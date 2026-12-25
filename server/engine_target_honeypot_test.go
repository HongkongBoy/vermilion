package server

import (
	"context"
	"errors"
	"testing"

	"github.com/wpsec/ARTEX-local/agent"
)

func TestStopWorkForTargetHoneypotUsesDedicatedCause(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		stop func(*Engine, int64) error
		want error
	}{
		{name: "自动规避", stop: (*Engine).StopWorkForTargetHoneypotAvoidance, want: agent.AbortWorkTargetHoneypotAvoided},
		{name: "操作员隔离", stop: (*Engine).StopWorkForTargetHoneypotIsolation, want: agent.AbortWorkTargetHoneypotIsolated},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			engine := NewEngine(nil)
			ctx, cancel := context.WithCancelCause(context.Background())
			engine.registerWork(42, cancel)
			if err := tt.stop(engine, 42); err != nil {
				t.Fatalf("stop work: %v", err)
			}
			<-ctx.Done()
			if !errors.Is(context.Cause(ctx), tt.want) {
				t.Fatalf("unexpected cancellation cause: %v", context.Cause(ctx))
			}
			_, complete := engine.detachWork(42)
			complete(nil)
		})
	}
}
