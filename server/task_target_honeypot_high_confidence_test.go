package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/notify"
)

func TestReportMarksSuspectedMediumAssessmentFinding(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Errorf("close manager: %v", err)
		}
	})
	task, err := m.CreateTask("蜜罐疑似报告标记", "fixture", nil, 0, 0)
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
	assetID, err := m.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://127.0.0.1:9446", TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM assets WHERE id=$1`, assetID) })
	const title = "synthetic suspected medium assessment finding"
	const summary = "synthetic suspected medium assessment details"
	recorded, err := task.Store.RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID: taskID, AssetIDs: []int64{assetID}, Severity: "medium", Name: title, Summary: summary,
		TargetEndpoint: &db.FindingTargetEndpoint{AssetID: assetID, Port: 9446, Scheme: "https"},
	})
	if err != nil {
		t.Fatal(err)
	}
	risk, err := m.pg.RecordTaskTargetHoneypot(db.TaskTargetHoneypotInput{
		TaskID: taskID, AssetID: assetID, Port: 9446, Scheme: "https",
		Source: "detector", Signal: "service_observation", Confidence: "low",
	})
	if err != nil {
		t.Fatal(err)
	}
	if suspected, err := m.pg.FindingTargetHoneypotSuspected(recorded.FindingID); err != nil || suspected {
		t.Fatalf("unassessed service observation marked suspected=%v err=%v", suspected, err)
	}
	assessment, created, err := m.pg.CreateTaskTargetHoneypotLLMAssessment(db.TaskTargetHoneypotLLMAssessmentInput{
		RiskID: risk.ID, TaskID: taskID, SummaryHash: strings.Repeat("d", 64),
		RuleVersion: "fixture-rules", PromptVersion: "fixture-prompt",
		AssessmentInput: []byte(`{"http_exchange_available":true}`),
	})
	if err != nil || !created || assessment == nil {
		t.Fatalf("create assessment: assessment=%+v created=%v err=%v", assessment, created, err)
	}
	if _, isolation, err := m.pg.CompleteTaskTargetHoneypotLLMAssessment(assessment.ID, db.TaskTargetHoneypotLLMAssessmentResult{
		Assessment: "suspected", Confidence: "medium",
		SupportingSignalIDs:     []string{"target_honeypot:service_observation"},
		RecommendedVerification: "independent_request", ReasonCode: "suspicious_behavior",
		AdversarialAnalysis: "medium-confidence suspicion stays testable", ModelID: "fixture", LatencyMS: 1,
	}); err != nil || isolation != nil {
		t.Fatalf("suspected/medium assessment: isolation=%+v err=%v", isolation, err)
	}
	if suspected, err := m.pg.FindingTargetHoneypotSuspected(recorded.FindingID); err != nil || !suspected {
		t.Fatalf("suspected medium endpoint finding not marked: suspected=%v err=%v", suspected, err)
	}
	s := &Server{m: m}
	response := httptest.NewRecorder()
	s.getReport(response, httptest.NewRequest(http.MethodGet, "/api/report?task="+task.ID, nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "【疑似蜜罐】"+title) ||
		!strings.Contains(response.Body.String(), summary) {
		t.Fatalf("report omitted suspected honeypot label: status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestHighConfidenceSuspectedAssessmentAutoAvoidsEndpoint(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Errorf("close manager: %v", err)
		}
	})
	task, err := m.CreateTask("https://target.example.test", "fixture", nil, 0, 0)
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
	assetID, err := m.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://127.0.0.1:9451", TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM assets WHERE id=$1`, assetID) })
	risk, err := m.pg.RecordTaskTargetHoneypot(db.TaskTargetHoneypotInput{
		TaskID: taskID, AssetID: assetID, Port: 9451, Scheme: "https",
		Source: "worker", Signal: "service_observation", Confidence: "low",
	})
	if err != nil {
		t.Fatal(err)
	}
	assessment, created, err := m.pg.CreateTaskTargetHoneypotLLMAssessment(db.TaskTargetHoneypotLLMAssessmentInput{
		RiskID: risk.ID, TaskID: taskID, SummaryHash: strings.Repeat("e", 64),
		RuleVersion: "fixture-rules", PromptVersion: "fixture-prompt",
		AssessmentInput: []byte(`{"http_exchange_available":true}`),
	})
	if err != nil || !created || assessment == nil {
		t.Fatalf("create assessment: assessment=%+v created=%v err=%v", assessment, created, err)
	}
	_, isolation, err := m.pg.CompleteTaskTargetHoneypotLLMAssessment(assessment.ID, db.TaskTargetHoneypotLLMAssessmentResult{
		Assessment: "suspected", Confidence: "high",
		SupportingSignalIDs:     []string{"target_honeypot:service_observation"},
		RecommendedVerification: "none", ReasonCode: "suspicious_behavior",
		ModelID: "fixture", LatencyMS: 1,
	})
	if err != nil || isolation == nil || isolation.Risk == nil ||
		isolation.Risk.Status != db.TaskTargetHoneypotStatusAvoided || !isolation.Risk.BlockRuleIDValid() {
		t.Fatalf("suspected/high assessment did not auto-avoid: isolation=%+v err=%v", isolation, err)
	}
	s := &Server{m: m}
	s.applyTargetHoneypotLLMOutcome(taskID, "suspected", isolation)
	events, err := m.pg.ListTaskSecurityEvents(taskID, 50)
	if err != nil {
		t.Fatal(err)
	}
	audited := false
	for _, event := range events {
		if event.EventType == "target_honeypot_avoided" && event.Detail == "classification=llm_high_confidence" {
			audited = true
		}
	}
	if !audited {
		t.Fatalf("auto-avoidance audit event missing: %+v", events)
	}
	var name, vulnClass string
	if err := m.pg.QueryRow(`SELECT snapshot->>'name', snapshot->>'vulnclass'
		FROM notification_events WHERE kind=$1 AND snapshot->>'task_id'=$2 ORDER BY id DESC LIMIT 1`,
		notify.EventTaskHoneypotDetected, task.ID).Scan(&name, &vulnClass); err != nil {
		t.Fatalf("auto-avoidance notification missing: %v", err)
	}
	if name != "LLM 高置信疑似蜜罐已自动规避" || vulnClass != "目标蜜罐规避" {
		t.Fatalf("auto-avoidance notification=(%q, %q)", name, vulnClass)
	}
}
