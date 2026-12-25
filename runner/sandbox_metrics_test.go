package runner

import "testing"

func TestNormalizeTaskDestructionCauseAllowsOnlyFixedLabels(t *testing.T) {
	for _, cause := range []string{"", TaskDestructionCauseClosed, TaskDestructionCauseDeleted, TaskDestructionCauseHoneypotDetected, TaskDestructionCauseTimeout, TaskDestructionCauseCompleted, TaskDestructionCauseStoppedByUser, TaskDestructionCauseScheduledPause, TaskDestructionCauseSupervisorShutdown} {
		if _, err := NormalizeTaskDestructionCause(cause); err != nil {
			t.Fatalf("cause %q: %v", cause, err)
		}
	}
	if _, err := NormalizeTaskDestructionCause("operator supplied text"); err == nil {
		t.Fatal("expected free-form cause to be rejected")
	}
}
