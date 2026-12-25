package db

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestFindingReportRecoveryBackoff(t *testing.T) {
	cases := []struct {
		attempt int
		want    time.Duration
	}{
		{attempt: 1, want: 2 * time.Minute},
		{attempt: 2, want: 5 * time.Minute},
		{attempt: 3, want: 15 * time.Minute},
		{attempt: 4, want: 30 * time.Minute},
		{attempt: 5, want: time.Hour},
		{attempt: 99, want: time.Hour},
	}
	for _, tc := range cases {
		if got := findingReportRecoveryBackoff(tc.attempt); got != tc.want {
			t.Errorf("attempt %d: backoff=%s, want %s", tc.attempt, got, tc.want)
		}
	}
}

func TestFindingReportRecoveryClaimLeaseAndCompletion(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close report recovery database: %v", err)
		}
	})

	task, err := d.CreateTask("报告恢复测试", "验证恢复租约", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.DeleteTask(task.ID); err != nil {
			t.Errorf("delete report recovery task: %v", err)
		}
	})
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if has, err := d.HasFindingReportRecoveries(ctx, task.ID); err != nil || has {
		t.Fatalf("empty recovery queue has_work=%t err=%v", has, err)
	}

	nodeID, err := d.Exploration(task.ExplorationID).AddNode(KindFinding, map[string]any{"summary": "恢复测试"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := d.AddFinding(task.ID, nodeID, "report-recovery", "恢复测试漏洞", SeverityHigh, "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}

	conversation, err := d.CreateConversation("reporter", "报告恢复测试", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.DeleteConversation(conversation.ID); err != nil {
			t.Errorf("delete report recovery conversation: %v", err)
		}
	})
	if _, err := d.AppendConvActivity(conversation.ID, Activity{
		Kind:   "user",
		Detail: fmt.Sprintf("finding recorded: %d\n{}", nodeID),
	}); err != nil {
		t.Fatal(err)
	}

	if queued, err := d.EnqueueTaskIncompleteFindingReportRecoveries(ctx, task.ID); err != nil || queued != 1 {
		t.Fatalf("enqueue queued=%d err=%v", queued, err)
	}
	if has, err := d.HasFindingReportRecoveries(ctx, task.ID); err != nil || !has {
		t.Fatalf("queued recovery has_work=%t err=%v", has, err)
	}
	claims, err := d.ClaimTaskFindingReportRecoveries(ctx, task.ID, 1, time.Minute)
	if err != nil || len(claims) != 1 {
		t.Fatalf("first claim=%+v err=%v", claims, err)
	}
	if claims[0].FindingID != findingID || claims[0].Attempts != 1 {
		t.Fatalf("unexpected recovery claim: %+v", claims[0])
	}
	if second, err := d.ClaimTaskFindingReportRecoveries(ctx, task.ID, 1, time.Minute); err != nil || len(second) != 0 {
		t.Fatalf("leased recovery was claimed again: %+v err=%v", second, err)
	}

	if _, err := d.SetFindingReportsByNodeID(ctx, nodeID, "详细报告", "交付报告", "CVSS:3.1/AV:N", claims[0].EvidenceVersion); err != nil {
		t.Fatal(err)
	}
	outcome, err := d.FinishFindingReportRecovery(ctx, *claims[0])
	if err != nil || outcome.State != findingReportRecoveryComplete || outcome.Ignored {
		t.Fatalf("finish outcome=%+v err=%v", outcome, err)
	}
	var state string
	if err := d.QueryRow(`SELECT state FROM finding_report_recoveries WHERE finding_id=$1`, findingID).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != findingReportRecoveryComplete {
		t.Fatalf("recovery state=%q, want complete", state)
	}
	if has, err := d.HasFindingReportRecoveries(ctx, task.ID); err != nil || has {
		t.Fatalf("completed recovery has_work=%t err=%v", has, err)
	}
	if queued, err := d.EnqueueTaskIncompleteFindingReportRecoveries(ctx, task.ID); err != nil || queued != 0 {
		t.Fatalf("complete report was re-enqueued: queued=%d err=%v", queued, err)
	}

	for _, tc := range []struct {
		name   string
		mutate string
	}{
		{
			name:   "detailed report missing",
			mutate: `UPDATE findings SET report='',report_evidence_version=0 WHERE id=$1`,
		},
		{
			name:   "delivery report missing",
			mutate: `UPDATE finding_delivery_reports SET content='',evidence_version=0 WHERE finding_id=$1`,
		},
		{
			name:   "detailed report stale",
			mutate: `UPDATE findings SET report_evidence_version=evidence_version+1 WHERE id=$1`,
		},
		{
			name: "delivery report stale",
			mutate: `UPDATE finding_delivery_reports report
				SET evidence_version=finding.evidence_version+1
				FROM findings finding
				WHERE report.finding_id=finding.id AND report.finding_id=$1`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := d.ExecContext(ctx, tc.mutate, findingID); err != nil {
				t.Fatal(err)
			}
			if queued, err := d.EnqueueTaskIncompleteFindingReportRecoveries(ctx, task.ID); err != nil || queued != 1 {
				t.Fatalf("enqueue partial report queued=%d err=%v", queued, err)
			}
			claims, err := d.ClaimTaskFindingReportRecoveries(ctx, task.ID, 1, time.Minute)
			if err != nil || len(claims) != 1 || claims[0].FindingID != findingID {
				t.Fatalf("claim partial report=%+v err=%v", claims, err)
			}
			if _, err := d.SetFindingReportsByNodeID(ctx, nodeID, "详细报告", "交付报告", "CVSS:3.1/AV:N", claims[0].EvidenceVersion); err != nil {
				t.Fatal(err)
			}
			outcome, err := d.FinishFindingReportRecovery(ctx, *claims[0])
			if err != nil || outcome.State != findingReportRecoveryComplete || outcome.Ignored {
				t.Fatalf("finish partial report outcome=%+v err=%v", outcome, err)
			}
		})
	}

	if _, err := d.ExecContext(ctx, `UPDATE findings SET report='',report_evidence_version=0 WHERE id=$1`, findingID); err != nil {
		t.Fatal(err)
	}
	if queued, err := d.EnqueueTaskIncompleteFindingReportRecoveries(ctx, task.ID); err != nil || queued != 1 {
		t.Fatalf("enqueue exhausted recovery queued=%d err=%v", queued, err)
	}
	if _, err := d.ExecContext(ctx, `
		UPDATE finding_report_recoveries
		SET state='failed',attempts=$2,next_attempt_at=now(),last_error='自动恢复已达到重试上限'
		WHERE finding_id=$1`, findingID, FindingReportRecoveryMaxAttempts); err != nil {
		t.Fatal(err)
	}
	if restarted, err := d.RestartTaskIncompleteFindingReportRecoveries(ctx, task.ID); err != nil || restarted != 1 {
		t.Fatalf("restart exhausted recovery restarted=%d err=%v", restarted, err)
	}
	claims, err = d.ClaimTaskFindingReportRecoveries(ctx, task.ID, 1, time.Minute)
	if err != nil || len(claims) != 1 || claims[0].Attempts != 1 {
		t.Fatalf("claim manually restarted recovery=%+v err=%v", claims, err)
	}
	if restarted, err := d.RestartTaskIncompleteFindingReportRecoveries(ctx, task.ID); err != nil || restarted != 0 {
		t.Fatalf("restart must not disrupt a live recovery lease: restarted=%d err=%v", restarted, err)
	}
}

func TestFindingReportRecoverySkipsAvoidedTarget(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	task, err := d.CreateTask("蜜罐报告恢复门禁", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	assetID, err := d.Assets().UpsertHTTPService(UpsertHTTPServiceReq{
		URL: "https://127.0.0.1:9446", TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, assetID) })
	finding, err := d.Exploration(task.ExplorationID).RecordFinding(context.Background(), RecordFindingInput{
		TaskID: task.ID, AssetIDs: []int64{assetID}, Severity: SeverityHigh, Summary: "synthetic avoided finding",
		TargetEndpoint: &FindingTargetEndpoint{AssetID: assetID, Port: 9446, Scheme: "https"},
	})
	if err != nil {
		t.Fatal(err)
	}
	conversation, err := d.CreateConversation("reporter", "蜜罐报告恢复门禁", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteConversation(conversation.ID) })
	if _, err := d.AppendConvActivity(conversation.ID, Activity{
		Kind: "user", Detail: fmt.Sprintf("finding recorded: %d\n{}", finding.NodeID),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecordAndAvoidTaskTargetHoneypot(TaskTargetHoneypotInput{
		TaskID: task.ID, AssetID: assetID, Port: 9446, Scheme: "https",
		Source: "detector", Signal: "interaction_trap", Confidence: "high",
	}); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	if queued, err := d.EnqueueTaskIncompleteFindingReportRecoveries(ctx, task.ID); err != nil || queued != 0 {
		t.Fatalf("avoided target enqueue queued=%d err=%v", queued, err)
	}
	if _, err := d.Exec(`INSERT INTO finding_report_recoveries(finding_id,task_id,node_id,evidence_version)
		VALUES($1,$2,$3,0)`, finding.FindingID, task.ID, finding.NodeID); err != nil {
		t.Fatal(err)
	}
	claims, err := d.ClaimTaskFindingReportRecoveries(ctx, task.ID, 1, time.Minute)
	if err != nil || len(claims) != 0 {
		t.Fatalf("avoided target claims=%+v err=%v", claims, err)
	}
	var state, lastError string
	if err := d.QueryRow(`SELECT state,last_error FROM finding_report_recoveries WHERE finding_id=$1`, finding.FindingID).Scan(&state, &lastError); err != nil {
		t.Fatal(err)
	}
	if state != findingReportRecoveryComplete || lastError != "目标端点存在未解除的蜜罐风险，不生成报告" {
		t.Fatalf("recovery state=%q last_error=%q", state, lastError)
	}
	if _, err := d.Exec(`UPDATE finding_report_recoveries SET state='running',attempts=1,evidence_version=0 WHERE finding_id=$1`, finding.FindingID); err != nil {
		t.Fatal(err)
	}
	outcome, err := d.FinishFindingReportRecovery(ctx, FindingReportRecovery{
		FindingID: finding.FindingID, TaskID: task.ID, NodeID: finding.NodeID, EvidenceVersion: 0, Attempts: 1,
	})
	if err != nil || outcome.State != findingReportRecoveryComplete || outcome.Ignored {
		t.Fatalf("running avoided recovery outcome=%+v err=%v", outcome, err)
	}
}
