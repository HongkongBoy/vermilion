package db

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestStructuredPortScopeRejectsAmbiguity(t *testing.T) {
	for _, raw := range []string{
		`{}`, `{"state":"none","allow":[]}`, `{"state":"none","allow":null,"deny":[]}`,
		`{"state":"uncertain","allow":[],"deny":[]}`, `{"state":"restricted","allow":[],"deny":[]}`,
		`{"state":"none","allow":[],"deny":["22"]}`, `{"state":"restricted","allow":[],"deny":["443"],"deny":["80"]}`,
		`{"state":"restricted","allow":[],"deny":["65536"]}`, `{"state":"restricted","allow":[],"deny":["22-20"]}`,
		`{"state":"restricted","allow":[],"deny":["8 0"]}`, `{"state":"restricted","allow":[80],"deny":[]}`,
		`{"state":"none","allow":[],"deny":[]} {}`, `{"state":"none","allow":[],"deny":[],"extra":false}`,
	} {
		if _, err := DecodePortScope(raw); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	for _, text := range []string{"0", "22,", "-1", "1e2", "443;80", "22, free text", "1--3", "65536", "8 0"} {
		if ValidateConstraintEnforcement(ConstraintTargetPort, text) == nil {
			t.Errorf("accepted %q", text)
		}
	}
	if ValidateConstraintEnforcement(ConstraintTargetPort, "1-65535,1-65535,1-65535") == nil {
		t.Fatal("overlapping ranges not bounded")
	}
	if ValidateConstraintEnforcement(ConstraintAI, "正常文本") != nil || ValidateConstraintEnforcement("invalid", "80") == nil {
		t.Fatal("enforcement modes")
	}
}

func TestStructuredPortScopeCombinesRules(t *testing.T) {
	pending, err := effectivePortPolicy([]byte(`{"state":"pending"}`), nil)
	if err != nil || !pending.Pending() || pending.Allows(80) || !pending.Explicit() {
		t.Fatalf("pending not enforced: %v", err)
	}
	scope, err := DecodePortScope(`{"state":"restricted","allow":["80","443","8000-8004"],"deny":["443"]}`)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(scope)
	if err != nil {
		t.Fatal(err)
	}
	rules := []Constraint{
		{Kind: "allow", Text: "443、8000-8003，9000", Enforcement: ConstraintTargetPort},
		{Kind: "deny", Text: "8003", Enforcement: ConstraintTargetPort},
		{Kind: "deny", Text: "8001", Enforcement: ConstraintAI},
	}
	p, err := effectivePortPolicy(raw, rules)
	if err != nil {
		t.Fatal(err)
	}
	for port := 0; port <= 65536; port++ {
		if p.Allows(port) != (port >= 8000 && port <= 8002) {
			t.Fatalf("port=%d", port)
		}
	}
	if p.Summary() != "仅限 8000-8002，禁止 443, 8003" {
		t.Fatal(p.Summary())
	}
	if err := p.restrict("allow", "80"); err != nil || p.Summary() != "禁止全部目标端口" {
		t.Fatal("empty intersection")
	}
}

func TestHoneypotAssessmentExcludedPortsAreTheOnlySkippedPorts(t *testing.T) {
	scope, err := DecodePortScope(`{"state":"restricted","allow":[],"deny":["2121","3000","3306","5432","5433","5672","5673","5984","6380","6381","7004","8084","8085","8086","8089","8500","8888","8889","9001","11211","15672","15673","2181","27017","27018","22"]}`)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := scope.policy()
	if err != nil {
		t.Fatal(err)
	}
	if !policy.Explicit() {
		t.Fatal("excluded-port policy is not explicit")
	}

	denied := map[int]struct{}{
		2121: {}, 3000: {}, 3306: {}, 5432: {}, 5433: {}, 5672: {}, 5673: {}, 5984: {},
		6380: {}, 6381: {}, 7004: {}, 8084: {}, 8085: {}, 8086: {}, 8089: {}, 8500: {},
		8888: {}, 8889: {}, 9001: {}, 11211: {}, 15672: {}, 15673: {}, 2181: {}, 27017: {},
		27018: {}, 22: {},
	}
	if len(denied) != 26 {
		t.Fatalf("expected 26 excluded ports, got %d", len(denied))
	}
	for port := 1; port <= 65535; port++ {
		_, wantDenied := denied[port]
		if policy.Allows(port) == wantDenied {
			t.Fatalf("port %d allowed=%t, want allowed=%t", port, policy.Allows(port), !wantDenied)
		}
	}
	if policy.Allows(0) || policy.Allows(65536) {
		t.Fatal("out-of-range ports must remain denied")
	}
}

func TestPortConstraintSnapshotAndManualEdits(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("合成范围", "只保留两个端口", TaskCreateOptions{RequirePortExtraction: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := d.DeleteTask(task.ID); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	}()
	store := d.Exploration(task.ExplorationID)
	check := func(allow80, allow443 bool) {
		t.Helper()
		p, err := d.TaskPortPolicy(task.ID)
		if err != nil || p.Allows(80) != allow80 || p.Allows(443) != allow443 {
			t.Fatalf("policy %s %v", p.Summary(), err)
		}
		_, display, err := store.ConstraintsWithPolicy()
		if err != nil || display.Summary() != p.Summary() {
			t.Fatalf("display %s %v", display.Summary(), err)
		}
		ok, err := d.taskTargetPortAllowed(task.ID, 443)
		if err != nil || ok != allow443 {
			t.Fatalf("transactional scope %v %v", ok, err)
		}
	}
	check(false, false)
	if _, err := d.Exec(`UPDATE tasks SET port_scope=NULL WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	pending, err := store.PortScopePending()
	if err != nil || !pending {
		t.Fatalf("legacy NULL scope pending=%v err=%v", pending, err)
	}
	check(false, false)
	scope := TaskPortScope{State: "restricted", Allow: []string{"80", "443"}, Deny: []string{}}
	if err := store.SavePortScope(t.Context(), scope); err != nil {
		t.Fatal(err)
	}
	if err := store.SavePortScope(t.Context(), TaskPortScope{State: "none", Allow: []string{}, Deny: []string{}}); err == nil {
		t.Fatal("baseline changed")
	}
	if _, err := store.AddConstraint("deny", "443", "goals"); err != nil {
		t.Fatal(err)
	}
	check(true, true)
	id, err := store.AddHumanConstraint("deny", "443", ConstraintTargetPort)
	if err != nil {
		t.Fatal(err)
	}
	check(true, false)
	if err := store.UpdateConstraint(id, "allow", "80", ConstraintAI); !errors.Is(err, ErrConstraintMismatch) {
		t.Fatalf("downgrade: %v", err)
	}
	if err := store.UpdateConstraint(id, "deny", "80", ConstraintTargetPort); err != nil {
		t.Fatal(err)
	}
	check(false, true)
	if err := store.DeleteConstraint(id); err != nil {
		t.Fatal(err)
	}
	check(true, true)
}

func TestTaskCreationPersistsUnrestrictedPortScope(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("无端口限制", "普通本地任务", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := d.DeleteTask(task.ID); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	}()
	policy, err := d.TaskPortPolicy(task.ID)
	if err != nil || policy.Pending() || policy.Explicit() || !policy.Allows(80) {
		t.Fatalf("unrestricted policy=%+v err=%v", policy, err)
	}
	pending, err := d.Exploration(task.ExplorationID).PortScopePending()
	if err != nil || pending {
		t.Fatalf("unrestricted scope pending=%v err=%v", pending, err)
	}
}

func TestTaskAuditGroupingBeforePagination(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("合成审计", "本地测试", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := d.DeleteTask(task.ID); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	}()
	for i, category := range []string{"scope", "intercept", "task_port_scope", "scope", "scope"} {
		source := "sandbox_egress"
		if i == 4 {
			source = "target_asset"
		}
		_, err := d.AppendTaskSecurityEvent(TaskSecurityEventInput{TaskID: task.ID, IntentID: int64(i + 1), Source: source, EventType: "sandbox_egress_denied", Severity: "warning", Detail: "category=" + category + "/host=192.0.2.1/port=443"})
		if err != nil {
			t.Fatal(err)
		}
	}
	rows, total, err := d.TaskSecurityEventPage(task.ID, 0, 1, true, "443", true)
	if err != nil || total != 3 || len(rows) != 1 || rows[0].Occurrence != 2 || rows[0].IntentID == nil || *rows[0].IntentID != 4 {
		t.Fatalf("group total=%d rows=%v err=%v", total, rows, err)
	}
	rows, total, err = d.TaskSecurityEventPage(task.ID, 1, 1, true, "", true)
	if err != nil || total != 3 || len(rows) != 1 || rows[0].Occurrence != 1 {
		t.Fatalf("second page total=%d err=%v", total, err)
	}
	rows, total, err = d.TaskSecurityEventPage(task.ID, 0, 10, true, "资产拦截", true)
	if err != nil || total != 1 || len(rows) != 1 || rows[0].Category != "intercept" {
		t.Fatalf("search total=%d err=%v", total, err)
	}
	rows, total, err = d.ListTaskEnvironmentSecurityEventsPage(task.ID, 0, 10)
	if err != nil || total != 4 || len(rows) != 4 {
		t.Fatalf("raw total=%d err=%v", total, err)
	}
}
