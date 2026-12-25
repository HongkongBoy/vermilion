package agent

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/wpsec/ARTEX-local/db"
)

func TestFindingCandidatePlannerPermissionsAndDecisions(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("review", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ctx := t.Context()
	store := d.Exploration(task.ExplorationID)
	worker := NewToolSet(store, "work#1")
	worker.SetTaskID(task.ID)
	intent, err := store.AddIntent(map[string]any{"summary": "case"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	worker.workerIntentID = intent
	planner := NewToolSet(store, "planner")
	planner.SetTaskID(task.ID)
	tools := planner.PlannerTools()
	byName := map[string]actool.CoreTool{}
	for _, tool := range tools {
		byName[tool.Name()] = tool
	}
	for _, name := range []string{"list_finding_candidates", "review_finding_candidate"} {
		if byName[name] == nil {
			t.Fatal("missing review tool", name)
		}
	}
	injected := append(worker.WorkerTools(), byName["review_finding_candidate"], byName["list_finding_candidates"], actool.Build(actool.Spec{Name: "update_finding_report"}))
	permitted, guidance := findingWorkflowTools("worker", injected)
	if !strings.Contains(guidance, "不要自行生成报告") {
		t.Fatal("worker guidance missing")
	}
	for _, tool := range permitted {
		switch tool.Name() {
		case "list_finding_candidates", "review_finding_candidate", "update_finding_report":
			t.Fatal("worker can review or publish")
		}
	}
	call := func(tool actool.CoreTool, args map[string]any, wantErr bool) string {
		t.Helper()
		raw, err := json.Marshal(args)
		if err != nil {
			t.Fatal(err)
		}
		result, err := tool.Call(ctx, raw, nil)
		if err != nil || result.IsError != wantErr {
			t.Fatalf("%s expected error=%t got %s err=%v", tool.Name(), wantErr, result.Flatten(), err)
		}
		return result.Flatten()
	}
	asset, err := d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://127.0.0.1:9443", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Assets().DeleteByIDs([]int64{asset})
	args := map[string]any{"vulnclass": "fixture", "summary": "review", "severity": "low", "asset_ids": []int64{asset}, "target_endpoint": db.FindingTargetEndpoint{AssetID: asset, Port: 9443, Scheme: "https"}, "intent_id": intent + 1, "evidence_hint_id": nil}
	call(worker.addFinding(), args, true)
	delete(args, "intent_id")
	submit := func(evidence string) db.FindingCandidate {
		t.Helper()
		args["evidence"] = evidence
		var c db.FindingCandidate
		if err := json.Unmarshal([]byte(call(worker.addFinding(), args, false)), &c); err != nil || c.IntentID != intent || c.Status != "pending" {
			t.Fatal("submission", err)
		}
		return c
	}
	one := submit("first")
	if got := call(byName["list_finding_candidates"], map[string]any{"candidate_id": nil}, false); !strings.Contains(got, one.DedupeKey) || strings.Contains(got, "first") {
		t.Fatal("invalid compact list")
	}
	if got := call(byName["list_finding_candidates"], map[string]any{"candidate_id": one.ID}, false); !strings.Contains(got, "first") {
		t.Fatal("missing evidence")
	}
	call(planner.goalMet(), map[string]any{"reason": "fixture"}, true)
	if planner.GoalMet {
		t.Fatal("pending candidates bypassed completion")
	}
	review := byName["review_finding_candidate"]
	var main db.FindingCandidate
	accept := map[string]any{"action": "accept", "candidate_id": one.ID, "finding_node_id": nil}
	if err := json.Unmarshal([]byte(call(review, accept, false)), &main); err != nil || main.Status != "accepted" || main.NodeID <= 0 {
		t.Fatal("accept", err)
	}
	call(review, accept, false)
	two := submit("second")
	if two.ExistingNodeID != main.NodeID {
		t.Fatal("missing formal hint")
	}
	merge := map[string]any{"action": "merge", "candidate_id": two.ID, "finding_node_id": main.NodeID}
	for range 2 {
		if got := call(review, merge, false); !strings.Contains(got, "merged") || !strings.Contains(got, "steer_work") {
			t.Fatal("merge feedback")
		}
	}
	three := submit("third")
	reject := map[string]any{"action": "reject", "candidate_id": three.ID, "reason": "unknown"}
	call(review, reject, true)
	reject["reason"] = "false_positive"
	call(review, reject, false)
	call(review, map[string]any{"action": "accept", "candidate_id": three.ID}, true)
	call(worker.reviewFindingCandidate(), accept, true)
	call(planner.goalMet(), map[string]any{"reason": "fixture"}, false)
	if !planner.GoalMet || !strings.Contains(renderTriggers(store, []TriggerEvent{{Kind: "finding_candidate", CandidateCount: 3}}), fmt.Sprintf("新提交 %d 条", 3)) {
		t.Fatal("unexpected completion or wake summary")
	}
}

func TestFindingCandidateReviewOnlyAfterRestart(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("review only", "", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	if open, err := store.HasOpenGoal(); err != nil || open {
		t.Fatal("expected no planning goal", err)
	}
	c, err := store.SubmitFindingCandidate(t.Context(), db.RecordFindingInput{TaskID: task.ID, Summary: "review only", Worker: "source"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	provider := &verificationProvider{calls: []verificationCall{
		{"list_finding_candidates", map[string]any{}},
		{"review_finding_candidate", map[string]any{"candidate_id": c.ID, "action": "reject", "reason": "insufficient_evidence"}},
	}}
	planner := NewPlanner(provider, "fixture", t.TempDir(), nil, 0, 8)
	planner.SetNonStreaming(func() bool { return true })
	met, _, err := planner.Plan(t.Context(), task.ID, d.Assets(), store, "", nil, nil)
	if err != nil || met || !strings.Contains(provider.system, "本轮仅处理已有发现候选") {
		t.Fatal("unexpected review-only round", err)
	}
	if left, err := store.PendingFindingCandidates(t.Context()); err != nil || left != 0 {
		t.Fatal("queue not processed", err)
	}
	if active, err := store.HasActiveIntent(); err != nil || active {
		t.Fatal("unexpected new work", err)
	}
}
