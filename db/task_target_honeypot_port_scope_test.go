package db

import (
	"testing"
	"time"
)

func TestTaskPortScopeFiltersHoneypotProbeCandidatesAndLegacyRisks(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	task, err := d.CreateTaskWithOptions("显式端口范围", "授权端口：80,443。", TaskCreateOptions{
		AntiHoneypotEnabled: true, RequirePortExtraction: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Exploration(task.ExplorationID).SavePortScope(t.Context(), TaskPortScope{
		State: "restricted", Allow: []string{"80", "443"}, Deny: []string{},
	}); err != nil {
		t.Fatal(err)
	}
	ip := "198.18.250.231"
	assetID, err := assets.UpsertIP(UpsertIPReq{
		IP: ip, TaskID: task.ID,
		OpenPorts: []PortService{{Port: 22, Service: "ssh"}, {Port: 80, Service: "http"}, {Port: 443, Service: "https"}, {Port: 3306, Service: "mysql"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := d.Exploration(task.ExplorationID).AddIntent(map[string]any{"summary": "授权端口只读观察"}, 5, []int64{assetID}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID); err != nil {
			t.Errorf("delete fixture task: %v", err)
		}
		if _, err := d.Exec(`DELETE FROM assets WHERE id=$1`, assetID); err != nil {
			t.Errorf("delete fixture asset: %v", err)
		}
	})

	created, err := assets.EnsureTaskTargetHoneypotProbeCandidates(task.ID, intentID)
	if err != nil || created != 2 {
		t.Fatalf("created=%d err=%v; want only two authorized probes", created, err)
	}
	candidatePage, candidateTotal, candidateAllTotal, err := d.ListTaskTargetHoneypotsFilteredPage(task.ID, nil, 0, 64, "active", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(candidatePage) != 2 || candidateTotal != 2 || candidateAllTotal != 2 {
		t.Fatalf("unverified observations page=%d total=%d all=%d; want both authorized weak clues visible", len(candidatePage), candidateTotal, candidateAllTotal)
	}

	var legacyRiskID int64
	if err := d.QueryRow(`
		INSERT INTO task_target_honeypots(task_id,asset_id,intent_id,source,signal,confidence,target_port,target_scheme,application_protocol,probe_status)
		VALUES($1,$2,$3,'worker','service_observation','low',22,'tcp','ssh','pending')
		RETURNING id`, task.ID, assetID, intentID).Scan(&legacyRiskID); err != nil {
		t.Fatalf("insert legacy out-of-scope candidate: %v", err)
	}
	if _, err := d.Exec(`UPDATE task_target_honeypots SET signal='interaction_trap' WHERE id=$1`, legacyRiskID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`
		INSERT INTO task_target_honeypots(task_id,asset_id,intent_id,source,signal,confidence,target_port,target_scheme,application_protocol,probe_status)
		VALUES($1,$2,$3,'worker','service_observation','low',0,'unknown','','pending')`, task.ID, assetID, intentID); err != nil {
		t.Fatalf("insert legacy candidate without a known port: %v", err)
	}
	if _, err := d.Exec(`UPDATE task_target_honeypots SET probe_status='observed',probe_attempts=1 WHERE task_id=$1 AND asset_id=$2 AND target_port IN (22,80)`, task.ID, assetID); err != nil {
		t.Fatal(err)
	}
	plannerCandidates, err := d.Exploration(task.ExplorationID).ListSuspectedTargetHoneypots(64)
	if err != nil {
		t.Fatal(err)
	}
	if len(plannerCandidates) != 1 || plannerCandidates[0].Port != 80 {
		t.Fatalf("planner candidates=%+v; want only the in-scope observed port", plannerCandidates)
	}
	if _, err := d.Exec(`UPDATE task_target_honeypots SET probe_status='pending',probe_attempts=0 WHERE id=$1`, legacyRiskID); err != nil {
		t.Fatal(err)
	}
	reportRisks, err := d.ListTaskTargetHoneypotsForReport(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(reportRisks) != 2 {
		t.Fatalf("report risks=%d; want only two authorized endpoints", len(reportRisks))
	}
	for _, risk := range reportRisks {
		if risk.Port == nil || (*risk.Port != 80 && *risk.Port != 443) {
			t.Errorf("out-of-scope report risk: %+v", risk)
		}
	}
	page, total, allTotal, err := d.ListTaskTargetHoneypotsFilteredPage(task.ID, nil, 0, 64, "", "interaction_trap", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(page) != 0 || total != 0 || allTotal != 0 {
		t.Fatalf("out-of-scope UI page=%d total=%d all=%d; want no records", len(page), total, allTotal)
	}
	auditSummary, _, _, err := d.TaskTargetHoneypotAuditFiltered(task.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	if auditSummary.OutOfScope != 2 {
		t.Fatalf("out-of-scope audit count=%d; want 2 including a missing port", auditSummary.OutOfScope)
	}

	targets, _, err := assets.ListTaskTargetHoneypotProbeTargetsAfter(task.ID, intentID, 0, 64)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 1 {
		t.Fatalf("probe targets=%d; want only the authorized endpoint still pending: %+v", len(targets), targets)
	}
	if targets[0].Port != 443 {
		t.Errorf("probe target port=%d; want only pending authorized port 443", targets[0].Port)
	}
	if attempt, err := assets.ClaimTaskTargetHoneypotProbe(task.ID, intentID, legacyRiskID); err != nil || attempt != 0 {
		t.Fatalf("out-of-scope risk claim attempt=%d err=%v; want no claim", attempt, err)
	}
	if _, err := d.Exec(`UPDATE task_target_honeypots SET probe_status='running',probe_attempts=1,probe_started_at=$2 WHERE id=$1`, legacyRiskID, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, matched, err := assets.TaskTargetHoneypotProbeTargetForActiveAttempt(task.ID, intentID, legacyRiskID); err != nil || matched {
		t.Fatalf("out-of-scope active risk matched=%v err=%v; want no match", matched, err)
	}
	if _, err := assets.TargetHoneypotVerificationEndpoint(task.ID, legacyRiskID); err == nil {
		t.Fatal("out-of-scope risk was exposed for verification")
	}

	_, _, err = d.RecordTaskTargetHoneypotCandidate(TaskTargetHoneypotInput{
		TaskID: task.ID, AssetID: assetID, IntentID: intentID, Port: 3306, Scheme: "tcp",
		Source: "worker", Signal: "service_observation", Confidence: "low",
	})
	if err == nil {
		t.Fatal("out-of-scope candidate registration succeeded")
	}
	_, err = d.RecordTaskTargetHoneypotWithDecision(TaskTargetHoneypotInput{
		TaskID: task.ID, AssetID: assetID, IntentID: intentID, Port: 22, Scheme: "tcp",
		Source: "worker", Signal: "inconsistent_service", Confidence: "medium",
	})
	if err == nil {
		t.Fatal("out-of-scope signal registration succeeded")
	}
	for _, record := range []func() error{
		func() error {
			_, err := d.RecordTaskTargetHoneypot(TaskTargetHoneypotInput{
				TaskID: task.ID, AssetID: assetID, Port: 22, Scheme: "tcp",
				Source: "detector", Signal: "interaction_trap", Confidence: "high",
			})
			return err
		},
		func() error {
			_, err := d.RecordAndAvoidTaskTargetHoneypot(TaskTargetHoneypotInput{
				TaskID: task.ID, AssetID: assetID, Port: 22, Scheme: "tcp",
				Source: "detector", Signal: "interaction_trap", Confidence: "high",
			})
			return err
		},
	} {
		if err := record(); err == nil {
			t.Fatal("out-of-scope public risk write succeeded")
		}
	}
}
