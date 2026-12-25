package db

import (
	"fmt"
	"testing"
	"time"
)

func TestTaskTargetHoneypotEvaluationCountsLatestLabelsAndAbstentions(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})

	task, err := d.CreateTaskWithOptions("蜜罐评测统计", "验证人工标签与模型结果统计", TaskCreateOptions{AntiHoneypotEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	host := fmt.Sprintf("artex-honeypot-eval-%d.example.test", time.Now().UnixNano())
	assetID, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: host, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID); err != nil {
			t.Errorf("delete fixture task: %v", err)
		}
		if _, err := d.Exec(`DELETE FROM assets WHERE domain=$1`, host); err != nil {
			t.Errorf("delete fixture assets: %v", err)
		}
	})

	createAssessment := func(risk *TaskTargetHoneypot, hash int64) int64 {
		t.Helper()
		assessment, created, err := d.CreateTaskTargetHoneypotLLMAssessment(TaskTargetHoneypotLLMAssessmentInput{
			RiskID: risk.ID, TaskID: task.ID, SummaryHash: fmt.Sprintf("%064x", hash),
			RuleVersion: "evaluation-test", PromptVersion: "evaluation-test",
			AssessmentInput: []byte(`{"http_exchange_available":true}`),
		})
		if err != nil || !created || assessment == nil {
			t.Fatalf("create model assessment=(%+v, %v), err=%v", assessment, created, err)
		}
		return assessment.ID
	}

	createCase := func(port int, verdict string, result *TaskTargetHoneypotLLMAssessmentResult, completeAfterReview bool) *TaskTargetHoneypot {
		t.Helper()
		risk, err := d.RecordTaskTargetHoneypot(TaskTargetHoneypotInput{
			TaskID: task.ID, AssetID: assetID, Port: port, Scheme: "http",
			Source: "worker", Signal: "service_observation", Confidence: "low",
		})
		if err != nil {
			t.Fatal(err)
		}

		var assessmentID int64
		if result != nil {
			assessmentID = createAssessment(risk, risk.ID)
			if !completeAfterReview {
				if _, _, err := d.CompleteTaskTargetHoneypotLLMAssessment(assessmentID, *result); err != nil {
					t.Fatalf("complete model assessment: %v", err)
				}
			}
		}

		review, err := d.RecordTaskTargetHoneypotOperatorReview(task.ID, risk.ID, verdict)
		if err != nil {
			t.Fatalf("record operator review: %v", err)
		}
		if completeAfterReview {
			if _, _, err := d.CompleteTaskTargetHoneypotLLMAssessment(assessmentID, *result); err != nil {
				t.Fatalf("complete model assessment after review: %v", err)
			}
			if _, err := d.Exec(`UPDATE task_target_honeypot_llm_assessments SET completed_at=$2 WHERE id=$1`,
				assessmentID, review.ReviewedAt.Add(time.Minute)); err != nil {
				t.Fatalf("place model completion after human review: %v", err)
			}
		}
		return risk
	}

	suspected := TaskTargetHoneypotLLMAssessmentResult{
		Assessment: "suspected", Confidence: "medium",
		SupportingSignalIDs:     []string{"target_honeypot:service_observation"},
		RecommendedVerification: "none", ReasonCode: "suspicious_behavior",
	}
	normal := TaskTargetHoneypotLLMAssessmentResult{
		Assessment: "normal", Confidence: "high",
		CounterSignalIDs:        []string{"target_honeypot:service_observation"},
		RecommendedVerification: "none", ReasonCode: "normal_behavior_explained",
	}
	abstain := TaskTargetHoneypotLLMAssessmentResult{
		Assessment: "needs_verification", Confidence: "medium",
		RecommendedVerification: "independent_request", ReasonCode: "prioritize_independent_verification",
	}

	createCase(18001, TaskTargetHoneypotOperatorReviewConfirmed, &suspected, false)
	createCase(18002, TaskTargetHoneypotOperatorReviewConfirmed, &normal, false)
	createCase(18003, TaskTargetHoneypotOperatorReviewConfirmed, &abstain, false)
	createCase(18004, TaskTargetHoneypotOperatorReviewConfirmed, &suspected, true)
	createCase(18005, TaskTargetHoneypotOperatorReviewFalsePositive, &suspected, false)
	createCase(18006, TaskTargetHoneypotOperatorReviewFalsePositive, &normal, false)
	createCase(18007, TaskTargetHoneypotOperatorReviewFalsePositive, &abstain, false)
	createCase(18008, TaskTargetHoneypotOperatorReviewFalsePositive, nil, false)
	pendingRisk, err := d.RecordTaskTargetHoneypot(TaskTargetHoneypotInput{
		TaskID: task.ID, AssetID: assetID, Port: 18010, Scheme: "http",
		Source: "worker", Signal: "service_observation", Confidence: "low",
	})
	if err != nil {
		t.Fatal(err)
	}
	oldAssessmentID := createAssessment(pendingRisk, pendingRisk.ID*2)
	if _, _, err := d.CompleteTaskTargetHoneypotLLMAssessment(oldAssessmentID, suspected); err != nil {
		t.Fatal(err)
	}
	createAssessment(pendingRisk, pendingRisk.ID*2+1)
	if _, err := d.RecordTaskTargetHoneypotOperatorReview(task.ID, pendingRisk.ID, TaskTargetHoneypotOperatorReviewConfirmed); err != nil {
		t.Fatal(err)
	}
	inconclusiveRisk := createCase(18009, TaskTargetHoneypotOperatorReviewConfirmed, nil, false)
	if _, err := d.RecordTaskTargetHoneypotOperatorReview(task.ID, inconclusiveRisk.ID, TaskTargetHoneypotOperatorReviewInconclusive); err != nil {
		t.Fatal(err)
	}

	got, err := d.TaskTargetHoneypotEvaluation(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := TaskTargetHoneypotEvaluationSummary{
		LabeledEndpoints: 9, PositiveLabels: 5, NegativeLabels: 4,
		HoneypotsDetected: 1, PositiveAsNormal: 1, NormalFalseAlarms: 1, NormalCorrect: 1,
		PositiveAbstentions: 1, NegativeAbstentions: 1,
		PositiveUnassessed: 2, NegativeUnassessed: 1, InconclusiveLabels: 1,
	}
	if got != want {
		t.Fatalf("evaluation summary=%+v, want %+v", got, want)
	}
}
