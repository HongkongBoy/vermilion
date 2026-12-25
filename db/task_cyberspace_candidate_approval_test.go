package db

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestTaskCyberspaceCandidateApprovalClaimAndRecovery(t *testing.T) {
	d := triggerDispatchTestDB(t)
	ctx := context.Background()
	task, err := d.CreateTaskWithOptions("candidate approval", "verify approval recovery", TaskCreateOptions{
		CyberspaceAuthorizationConfirmed: true,
		CyberspaceAuthorizationScopes:    []string{"target.example.invalid"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := d.DeleteTaskCascade(task.ID, true, false); err != nil {
			t.Errorf("clean up candidate approval task: %v", err)
		}
	})

	newCandidate := func(domain string) TaskCyberspaceCandidate {
		candidate := TaskCyberspaceCandidate{ID: uuid.NewString(), Domain: domain, Sources: []string{"fofa"}, Relation: "subdomain", OwnershipEvidence: []string{"same_root_domain"}, HandlingStatus: "pending"}
		if err := d.SaveTaskCyberspaceCandidates(ctx, task.ID, []TaskCyberspaceCandidate{candidate}); err != nil {
			t.Fatal(err)
		}
		return candidate
	}

	completed := newCandidate("complete.target.example.invalid")
	if err := d.ClaimTaskCyberspaceCandidateApproval(ctx, task.ID, completed.ID, TaskCyberspaceExecutionApprovedServices, "人工确认"); err != nil {
		t.Fatal(err)
	}
	if err := d.ClaimTaskCyberspaceCandidateApproval(ctx, task.ID, completed.ID, TaskCyberspaceExecutionApprovedServices, "并发确认"); err == nil {
		t.Fatal("concurrent approval claim unexpectedly succeeded")
	}
	registered, err := d.Assets().RegisterDiscoveredTaskDomains(task.ID, "target.example.invalid", []DiscoveredTaskDomain{{
		Domain: completed.Domain, Sources: completed.Sources, Relation: completed.Relation, OwnershipEvidence: append(completed.OwnershipEvidence, "human_confirmed_ownership"),
	}})
	if err != nil || len(registered) != 1 {
		t.Fatalf("register approved candidate asset=%+v err=%v", registered, err)
	}
	originID, err := d.Exploration(task.ExplorationID).OriginFactID()
	if err != nil {
		t.Fatal(err)
	}
	created, err := d.FinalizeTaskCyberspaceCandidateApproval(ctx, task.ID, completed.ID, TaskCyberspaceExecutionApprovedServices, "人工确认；执行模式：仅批准服务", task.ExplorationID, originID, []TaskCyberspaceCandidateIntent{{
		AssetID: registered[0].AssetID, CandidateID: completed.ID, CandidateDomain: completed.Domain, ScopeHost: completed.Domain,
		Summary: "测试人工确认的服务", Priority: "medium", Assessment: "人工确认", ExecutionMode: TaskCyberspaceExecutionApprovedServices,
		ServiceHints: []TaskCyberspaceServiceHint{{Host: completed.Domain, Port: "443", Protocol: "https"}},
	}})
	if err != nil || created != 1 {
		t.Fatalf("finalize candidate approval created=%d err=%v", created, err)
	}
	var status string
	if err := d.QueryRowContext(ctx, `SELECT handling_status FROM task_cyberspace_candidates WHERE task_id=$1 AND id=$2::uuid`, task.ID, completed.ID).Scan(&status); err != nil || status != "approved" {
		t.Fatalf("completed candidate status=%q err=%v", status, err)
	}

	released := newCandidate("released.target.example.invalid")
	if err := d.ClaimTaskCyberspaceCandidateApproval(ctx, task.ID, released.ID, TaskCyberspaceExecutionApprovedServices, "待回收"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `UPDATE task_cyberspace_candidates SET approval_started_at=now()-interval '5 minutes' WHERE task_id=$1 AND id=$2::uuid`, task.ID, released.ID); err != nil {
		t.Fatal(err)
	}
	approved, pending, err := d.RecoverTaskCyberspaceCandidateApprovals(ctx, false, time.Minute)
	if err != nil || approved != 0 || pending != 1 {
		t.Fatalf("recover abandoned approval approved=%d pending=%d err=%v", approved, pending, err)
	}
	if recovered, err := d.GetTaskCyberspaceCandidate(ctx, task.ID, released.ID); err != nil || recovered.HandlingStatus != "pending" {
		t.Fatalf("released candidate=%+v err=%v", recovered, err)
	}

	resumed := newCandidate("resumed.target.example.invalid")
	if err := d.ClaimTaskCyberspaceCandidateApproval(ctx, task.ID, resumed.ID, TaskCyberspaceExecutionFullAsset, "服务重启恢复"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exploration(task.ExplorationID).AddIntent(map[string]any{
		"summary": "persisted candidate intent", "source": "cyberspace_search", "candidate_id": resumed.ID,
	}, 8, nil, "cyberspace"); err != nil {
		t.Fatal(err)
	}
	approved, pending, err = d.RecoverTaskCyberspaceCandidateApprovals(ctx, true, 0)
	if err != nil || approved != 0 || pending != 1 {
		t.Fatalf("recover persisted approval approved=%d pending=%d err=%v", approved, pending, err)
	}
	if err := d.QueryRowContext(ctx, `SELECT handling_status FROM task_cyberspace_candidates WHERE task_id=$1 AND id=$2::uuid`, task.ID, resumed.ID).Scan(&status); err != nil || status != "pending" {
		t.Fatalf("resumed candidate status=%q err=%v", status, err)
	}
}
