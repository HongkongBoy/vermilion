package db

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestTaskTargetHoneypotAutoVerifyTiers(t *testing.T) {
	cases := []struct {
		name                           string
		signal, assessment, confidence string
		state                          string
		want                           bool
	}{
		{name: "behavior anomaly", signal: "inconsistent_service", confidence: "low", want: true},
		{name: "high suspected", signal: "service_observation", assessment: "suspected", confidence: "high", state: TaskTargetHoneypotLLMAssessmentDisplayed, want: true},
		{name: "medium suspected waits", signal: "service_observation", assessment: "suspected", confidence: "medium", state: TaskTargetHoneypotLLMAssessmentDisplayed, want: false},
		{name: "needs verification", signal: "service_observation", assessment: "needs_verification", confidence: "medium", state: TaskTargetHoneypotLLMAssessmentDisplayed, want: true},
		{name: "inconclusive waits", signal: "service_observation", assessment: "inconclusive", confidence: "medium", state: TaskTargetHoneypotLLMAssessmentDisplayed, want: false},
		{name: "failed assessment waits", signal: "service_observation", assessment: "suspected", confidence: "high", state: TaskTargetHoneypotLLMAssessmentFailed, want: false},
		{name: "no assessment waits", signal: "service_observation", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := taskTargetHoneypotAutoVerify(tc.signal, tc.assessment, tc.confidence, tc.state); got != tc.want {
				t.Fatalf("taskTargetHoneypotAutoVerify(%q,%q,%q,%q)=%v, want %v", tc.signal, tc.assessment, tc.confidence, tc.state, got, tc.want)
			}
		})
	}
}

func TestListSuspectedTargetHoneypotsExposesAutoVerifyTier(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	task, err := d.CreateTaskWithOptions("蜜罐候选分级", "验证自动核验分层", TaskCreateOptions{AntiHoneypotEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.DeleteTask(task.ID); err != nil {
			t.Errorf("delete test task: %v", err)
		}
	})
	host := fmt.Sprintf("candidate-tier-%x.invalid", time.Now().UnixNano())
	assetID, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: host, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := assets.DeleteByIDs([]int64{assetID}); err != nil {
			t.Errorf("delete test asset: %v", err)
		}
	})
	exploration := d.Exploration(task.ExplorationID)
	intentID, err := exploration.AddIntent(map[string]any{"summary": "候选分级测试意图"}, 5, []int64{assetID}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	lowRisk, _, err := d.RecordTaskTargetHoneypotCandidate(TaskTargetHoneypotInput{
		TaskID: task.ID, AssetID: assetID, IntentID: intentID, Port: 18081, Scheme: "http",
		Source: "worker", Signal: "service_observation", Confidence: "low",
	})
	if err != nil {
		t.Fatal(err)
	}
	highRisk, _, err := d.RecordTaskTargetHoneypotCandidate(TaskTargetHoneypotInput{
		TaskID: task.ID, AssetID: assetID, IntentID: intentID, Port: 18082, Scheme: "http",
		Source: "worker", Signal: "service_observation", Confidence: "low",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_target_honeypots SET probe_status='observed', probe_attempts=1 WHERE id IN ($1,$2)`, lowRisk.ID, highRisk.ID); err != nil {
		t.Fatal(err)
	}
	assessment, created, err := d.CreateTaskTargetHoneypotLLMAssessment(TaskTargetHoneypotLLMAssessmentInput{
		RiskID: highRisk.ID, TaskID: task.ID, SummaryHash: strings.Repeat("b", 64),
		RuleVersion: "rules-fixture", PromptVersion: "prompt-fixture",
		AssessmentInput: []byte(`{"http_exchange_available":true}`),
	})
	if err != nil || !created {
		t.Fatalf("create assessment: created=%v err=%v", created, err)
	}
	if _, _, err := d.CompleteTaskTargetHoneypotLLMAssessment(assessment.ID, TaskTargetHoneypotLLMAssessmentResult{
		Assessment: "needs_verification", Confidence: "medium", RecommendedVerification: "independent_request",
		ReasonCode: "prioritize_independent_verification", AdversarialAnalysis: "alternative checked",
		ModelID: "fixture", LatencyMS: 1,
	}); err != nil {
		t.Fatalf("complete assessment: %v", err)
	}
	candidates, err := exploration.ListSuspectedTargetHoneypots(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(candidates) != 2 || candidates[0].RiskID != highRisk.ID || !candidates[0].AutoVerify ||
		candidates[1].RiskID != lowRisk.ID || candidates[1].AutoVerify {
		t.Fatalf("candidates=%+v, want auto-verify candidate first and low-risk observation not auto-verified", candidates)
	}
}

func TestSuspectedAssessmentAutoAvoidsOnlyHighConfidence(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	task, err := d.CreateTaskWithOptions("蜜罐高置信自动规避", "验证高置信自动规避与中置信保留", TaskCreateOptions{AntiHoneypotEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.DeleteTask(task.ID); err != nil {
			t.Errorf("delete test task: %v", err)
		}
	})
	host := fmt.Sprintf("auto-avoid-%x.invalid", time.Now().UnixNano())
	assetID, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: host, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := assets.DeleteByIDs([]int64{assetID}); err != nil {
			t.Errorf("delete test asset: %v", err)
		}
	})
	exploration := d.Exploration(task.ExplorationID)
	intentID, err := exploration.AddIntent(map[string]any{"summary": "高置信自动规避测试意图"}, 5, []int64{assetID}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	complete := func(port int, confidence string) (*TaskTargetHoneypot, *TaskTargetHoneypotIsolation) {
		t.Helper()
		risk, _, err := d.RecordTaskTargetHoneypotCandidate(TaskTargetHoneypotInput{
			TaskID: task.ID, AssetID: assetID, IntentID: intentID, Port: port, Scheme: "http",
			Source: "worker", Signal: "service_observation", Confidence: "low",
		})
		if err != nil {
			t.Fatal(err)
		}
		assessment, created, err := d.CreateTaskTargetHoneypotLLMAssessment(TaskTargetHoneypotLLMAssessmentInput{
			RiskID: risk.ID, TaskID: task.ID, SummaryHash: fmt.Sprintf("%064x", port),
			RuleVersion: "rules-fixture", PromptVersion: "prompt-fixture",
			AssessmentInput: []byte(`{"http_exchange_available":true}`),
		})
		if err != nil || !created {
			t.Fatalf("create assessment: created=%v err=%v", created, err)
		}
		completed, isolation, err := d.CompleteTaskTargetHoneypotLLMAssessment(assessment.ID, TaskTargetHoneypotLLMAssessmentResult{
			Assessment: "suspected", Confidence: confidence, SupportingSignalIDs: []string{"target_honeypot:service_observation"},
			ReasonCode: "suspicious_behavior", RecommendedVerification: "none", ModelID: "fixture", LatencyMS: 1,
		})
		if err != nil || completed == nil {
			t.Fatalf("complete suspected/%s assessment: completed=%+v err=%v", confidence, completed, err)
		}
		current, err := scanTaskTargetHoneypot(d.QueryRow(`SELECT `+taskTargetHoneypotCols+` FROM task_target_honeypots WHERE id=$1`, risk.ID))
		if err != nil {
			t.Fatal(err)
		}
		return current, isolation
	}
	highRisk, highIsolation := complete(18101, "high")
	if highIsolation == nil || highIsolation.Risk == nil || highIsolation.Risk.Status != TaskTargetHoneypotStatusAvoided ||
		!highIsolation.Risk.BlockRuleIDValid() || highIsolation.Risk.VerificationBasis != "llm_high_confidence" || !highIsolation.AvoidanceApplied {
		t.Fatalf("suspected/high endpoint was not auto-avoided: risk=%+v isolation=%+v", highRisk, highIsolation)
	}
	if highRisk.Status != TaskTargetHoneypotStatusAvoided || highRisk.AvoidedAt == nil {
		t.Fatalf("suspected/high risk status=%+v", highRisk)
	}
	mediumRisk, mediumIsolation := complete(18102, "medium")
	if mediumIsolation != nil || mediumRisk.Status != TaskTargetHoneypotStatusSuspected || mediumRisk.BlockRuleIDValid() {
		t.Fatalf("suspected/medium endpoint must stay testable: risk=%+v isolation=%+v", mediumRisk, mediumIsolation)
	}
	var avoidedRules int
	if err := d.QueryRow(`SELECT count(*) FROM task_intercept_rules WHERE task_id=$1 AND note LIKE '%LLM 高置信疑似%'`, task.ID).Scan(&avoidedRules); err != nil {
		t.Fatal(err)
	}
	if avoidedRules != 1 {
		t.Fatalf("high-confidence avoided rules=%d, want one exact endpoint rule", avoidedRules)
	}
}
