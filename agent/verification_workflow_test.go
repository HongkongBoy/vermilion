package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/wpsec/ARTEX-local/db"
)

type verificationCall struct {
	name  string
	input any
}

type verificationProvider struct {
	calls  []verificationCall
	system string
}

type plannerFinalTextProvider struct {
	text string
}

func (p plannerFinalTextProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(p.text)}}, "end_turn", llm.Usage{}, nil
}

func (plannerFinalTextProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func (p *verificationProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.system = strings.Join(req.System, "\n")
	if len(p.calls) == 0 {
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("完成")}}, "end_turn", llm.Usage{}, nil
	}
	call := p.calls[0]
	p.calls = p.calls[1:]
	input, err := json.Marshal(call.input)
	if err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: fmt.Sprintf("call-%d", len(p.calls)), Name: call.name, Input: input}}}, "tool_use", llm.Usage{}, nil
}

func (p *verificationProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func TestPentestNativeChatAndFindingSchema(t *testing.T) {
	oldOverride := PromptOverride
	PromptOverride = func(key string) (string, bool) {
		prompt, ok := BuiltinPromptSeeds()[key]
		return prompt, ok
	}
	t.Cleanup(func() { PromptOverride = oldOverride })
	provider := &verificationProvider{}
	chat := NewChatAgent(provider, "fixture", t.TempDir(), nil, 0)
	chat.SetNonStreaming(func() bool { return true })
	if _, err := chat.Chat(t.Context(), "pentest", "fixture-session", "检查授权的本地目标", 8, time.Minute, false, nil); err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"候选漏洞与证据交接", "独立命令", "没有任务上下文"} {
		if !strings.Contains(provider.system, part) {
			t.Fatalf("native pentest chat missing %q", part)
		}
	}
	schema := NewToolSet(nil, "").addFinding().InputSchema()
	if _, ok := schema["properties"].(map[string]any)["evidence"]; !ok {
		t.Fatal("report_finding evidence field missing")
	}
	for _, field := range schema["required"].([]string) {
		if field == "evidence" {
			t.Fatal("report_finding evidence contract changed")
		}
	}
}

// The scripted provider exercises the native tool and graph plumbing; it does not
// measure whether a real model follows the verification instructions.
func TestVerificationWorkflowUsesNativeWorkerAndPlanner(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	for _, verified := range []bool{true, false} {
		t.Run(fmt.Sprint(verified), func(t *testing.T) {
			task, err := d.CreateTask("verification fixture", "evaluate candidate", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
			as := d.Assets()
			assetID, err := as.UpsertApp(db.UpsertAppReq{Name: fmt.Sprintf("verification-%d-%d", task.ID, time.Now().UnixNano()), TaskID: task.ID})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = as.DeleteByIDs([]int64{assetID}) })
			ts := d.Exploration(task.ExplorationID)
			intentID, err := ts.AddIntent(map[string]any{"summary": "inspect candidate", "asset_ids": []int64{assetID}}, 5, []int64{assetID}, "planner")
			if err != nil {
				t.Fatal(err)
			}
			intent, err := ts.GetNode(intentID)
			if err != nil {
				t.Fatal(err)
			}
			first := &verificationProvider{calls: []verificationCall{{"record_fact", map[string]any{"summary": "候选待复核: fixture", "detail": "High; observed response", "confidence": "inferred", "intent_id": intentID, "asset_ids": []int64{assetID}}}}}
			worker := NewWorker(first, "fixture", t.TempDir(), nil, 0, 8)
			worker.SetNonStreaming(func() bool { return true })
			_, counts, err := worker.Execute(t.Context(), "first", task.ID, as, ts, intent, nil, nil, nil, nil)
			if err != nil || counts.Facts != 1 || counts.Findings != 0 || !strings.Contains(first.system, "候选漏洞复核与交接") {
				t.Fatalf("candidate run counts=%+v err=%v", counts, err)
			}
			facts, err := ts.ListByKind(db.KindFact, 100)
			if err != nil {
				t.Fatal(err)
			}
			var candidateID int64
			for _, f := range facts {
				if strings.Contains(string(f.Payload), "候选待复核") {
					candidateID = f.ID
				}
			}
			if candidateID == 0 {
				t.Fatal("candidate fact not recorded")
			}
			if err := ts.SetIntentState(intentID, "done"); err != nil {
				t.Fatal(err)
			}
			plannerProvider := &verificationProvider{calls: []verificationCall{{"add_intent", map[string]any{"summary": fmt.Sprintf("独立复核候选 fact %d", candidateID), "parent_ids": []int64{candidateID}, "asset_ids": []int64{assetID}}}}}
			planner := NewPlanner(plannerProvider, "fixture", t.TempDir(), nil, 0, 8)
			planner.SetNonStreaming(func() bool { return true })
			if _, _, err := planner.Plan(t.Context(), task.ID, as, ts, "evaluate candidate", nil, nil); err != nil || !strings.Contains(plannerProvider.system, "候选漏洞复核") {
				t.Fatalf("planner err=%v", err)
			}
			intents, err := ts.ListByKind(db.KindIntent, 100)
			if err != nil {
				t.Fatal(err)
			}
			var verification *db.Node
			for _, node := range intents {
				if node.ID != intentID {
					verification = node
				}
			}
			if verification == nil {
				t.Fatal("verification intent missing")
			}
			var anchorCount int
			if err := d.QueryRow(`SELECT count(*) FROM exploration_anchors WHERE node_id=$1 AND asset_id=$2`, verification.ID, assetID).Scan(&anchorCount); err != nil || anchorCount != 1 {
				t.Fatalf("verification intent lost asset: count=%d err=%v", anchorCount, err)
			}
			edges, err := ts.Edges(100)
			if err != nil {
				t.Fatal(err)
			}
			linked := false
			for _, edge := range edges {
				linked = linked || (edge.From == candidateID && edge.To == verification.ID && edge.Rel == db.RelDerivedFrom)
			}
			if !linked {
				t.Fatal("verification intent lost candidate lineage")
			}
			calls := []verificationCall{{"node_detail", map[string]any{"id": candidateID}}}
			if verified {
				calls = append(calls, verificationCall{"report_finding", map[string]any{"vulnclass": "fixture", "severity": "high", "summary": "verified fixture", "evidence": fmt.Sprintf("candidate fact %d: trigger, observed result, independent verification", candidateID), "intent_id": verification.ID, "asset_ids": []int64{assetID}}})
			} else {
				calls = append(calls, verificationCall{"record_fact", map[string]any{"summary": fmt.Sprintf("候选复核未确认 fact %d", candidateID), "detail": "independent check failed", "intent_id": verification.ID, "asset_ids": []int64{assetID}}})
			}
			verifyProvider := &verificationProvider{calls: calls}
			verifier := NewWorker(verifyProvider, "fixture", t.TempDir(), nil, 0, 8)
			verifier.SetNonStreaming(func() bool { return true })
			_, counts, err = verifier.Execute(t.Context(), "second", task.ID, as, ts, verification, nil, nil, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			findings, err := ts.ListByKind(db.KindFinding, 100)
			if err != nil || len(findings) != 0 || counts.Findings != 0 || (verified && counts.Candidates != 1) || (!verified && (counts.Candidates != 0 || counts.Facts != 1)) {
				t.Fatalf("verified=%v findings=%+v counts=%+v err=%v", verified, findings, counts, err)
			}
			if verified {
				queue, err := ts.FindingCandidates(t.Context(), "", 0, 0)
				if err != nil || len(queue) != 1 || queue[0].IntentID != verification.ID || !strings.Contains(verifyProvider.system, "只提交候选") {
					t.Fatal("candidate handoff", err)
				}
				plannerProvider.calls = []verificationCall{
					{"list_finding_candidates", map[string]any{"candidate_id": queue[0].ID}},
					{"review_finding_candidate", map[string]any{"candidate_id": queue[0].ID, "action": "accept"}},
				}
				if _, _, err = planner.Plan(t.Context(), task.ID, as, ts, "evaluate candidate", nil, nil); err != nil || !strings.Contains(plannerProvider.system, "逐条终审") {
					t.Fatal("planner review", err)
				}
				findings, err = ts.ListByKind(db.KindFinding, 100)
				if err != nil || len(findings) != 1 || !strings.Contains(string(findings[0].Payload), "independent verification") {
					t.Fatal("accepted evidence", err)
				}
			}
			if !verified {
				result := callReadJSON(t, NewToolSet(ts, "planner").listFacts(), fmt.Sprintf(`{"q":"fact %d"}`, candidateID))
				if !strings.Contains(fmt.Sprint(result), "候选复核未确认") {
					t.Fatalf("verification result not searchable by candidate: %v", result)
				}
			}
		})
	}
}

func TestPlannerAutomaticallyReportsFinalAnalysisForCompletedIntents(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	task, err := d.CreateTaskWithOptions("Planner 蜜罐分析交接测试", "验证已完成意图分析自动交接", db.TaskCreateOptions{AntiHoneypotEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.DeleteTask(task.ID); err != nil {
			t.Errorf("delete test task: %v", err)
		}
	})
	assetID, err := d.Assets().UpsertApp(db.UpsertAppReq{Name: "analysis-handoff-fixture", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := d.Assets().DeleteByIDs([]int64{assetID}); err != nil {
			t.Errorf("delete test asset: %v", err)
		}
	})
	store := d.Exploration(task.ExplorationID)
	intentID, err := store.AddIntent(map[string]any{"summary": "完成授权服务行为复核"}, 5, []int64{assetID}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetIntentState(intentID, "done"); err != nil {
		t.Fatal(err)
	}
	planner := NewPlanner(plannerFinalTextProvider{text: "  8080 服务行为与已登记产品不一致，建议对照原始响应复核。  "}, "fixture", t.TempDir(), nil, 0, 8)
	planner.SetNonStreaming(func() bool { return true })
	var reported []TargetHoneypotPlannerAnalysis
	planner.SetTargetHoneypotPlannerAnalysisReporter(func(analysis TargetHoneypotPlannerAnalysis) error {
		reported = append(reported, analysis)
		return nil
	})
	triggers := []TriggerEvent{
		{Kind: "done", IntentID: intentID},
		{Kind: "finding", IntentID: intentID + 1},
		{Kind: "done", IntentID: intentID},
	}
	if _, _, err := planner.Plan(t.Context(), task.ID, d.Assets(), store, "复核授权服务", triggers, nil); err != nil {
		t.Fatal(err)
	}
	if len(reported) != 1 || reported[0].Summary != "8080 服务行为与已登记产品不一致，建议对照原始响应复核。" {
		t.Fatalf("Planner analysis handoff=%+v", reported)
	}
	if len(reported[0].IntentIDs) != 1 || reported[0].IntentIDs[0] != intentID {
		t.Fatalf("handoff should contain only unique completed Worker intents, got %v", reported[0].IntentIDs)
	}
}

func TestRenderTriggersHandsOffCompletedTargetHoneypotVerification(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	task, err := d.CreateTask("蜜罐核验触发交接测试", "交接已完成的离线核验", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.DeleteTask(task.ID); err != nil {
			t.Errorf("delete test task: %v", err)
		}
	})
	store := d.Exploration(task.ExplorationID)
	intentID, err := store.AddIntent(map[string]any{
		"summary":                 "离线核验蜜罐线索",
		"target_honeypot_risk_id": 73,
	}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetIntentState(intentID, "done"); err != nil {
		t.Fatal(err)
	}

	trigger := renderTriggers(store, []TriggerEvent{{Kind: "done", IntentID: intentID}})
	for _, expected := range []string{
		"【蜜罐核验交接】",
		"review_target_honeypot",
		"risk_id=73",
		fmt.Sprintf("verification_intent_id=%d", intentID),
		"先读取该意图的事实和输出",
	} {
		if !strings.Contains(trigger, expected) {
			t.Fatalf("completed verification trigger missing %q: %s", expected, trigger)
		}
	}
}
