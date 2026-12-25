package server

import (
	"testing"

	"github.com/wpsec/ARTEX-local/agent"
)

func TestDuplicateFindingNotifyClassifiesSteeringTrigger(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Errorf("close manager: %v", err)
		}
	})
	task, err := m.CreateTask("dup trigger", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, err := parseTaskID(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := m.pg.DeleteTask(taskID); err != nil {
			t.Errorf("cleanup task: %v", err)
		}
	})
	task.NotifyFinding(11, agent.DuplicateFindingNoticePrefix+"主发现节点 #42：同端点未授权访问")
	triggers := task.drainTriggers()
	if len(triggers) != 1 || triggers[0].Kind != "finding_duplicate" || triggers[0].IntentID != 11 {
		t.Fatalf("duplicate finding trigger = %+v", triggers)
	}
	task.NotifyFinding(12, "普通新发现")
	triggers = task.drainTriggers()
	if len(triggers) != 1 || triggers[0].Kind != "finding" || triggers[0].IntentID != 12 {
		t.Fatalf("new finding trigger = %+v", triggers)
	}
}
