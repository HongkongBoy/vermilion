package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/wpsec/ARTEX-local/db"
)

func TestTaskHoneypotAuditFilterPaginatesMatchingRecords(t *testing.T) {
	pg := openSandboxIntegrationDB(t)
	taskRow, err := pg.CreateTaskWithOptions("归档端点筛选", "验证归档记录分页", db.TaskCreateOptions{AntiHoneypotEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := pg.DeleteTask(taskRow.ID); err != nil {
			t.Errorf("清理测试任务：%v", err)
		}
	})
	assets := pg.Assets()
	assetID, err := assets.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://127.0.0.1:18444", TaskID: taskRow.ID})
	if err != nil {
		t.Fatal(err)
	}
	var suspectedRiskID int64
	for index, signal := range []string{"inconsistent_service", "service_observation", "inconsistent_service", "service_observation"} {
		risk, err := pg.RecordTaskTargetHoneypot(db.TaskTargetHoneypotInput{
			TaskID: taskRow.ID, AssetID: assetID, Port: 18444 + index, Scheme: "https",
			Source: "detector", Signal: signal, Confidence: "medium",
		})
		if err != nil {
			t.Fatal(err)
		}
		if index == 1 {
			suspectedRiskID = risk.ID
		}
	}
	assessment, created, err := pg.CreateTaskTargetHoneypotLLMAssessment(db.TaskTargetHoneypotLLMAssessmentInput{
		RiskID: suspectedRiskID, TaskID: taskRow.ID, SummaryHash: fmt.Sprintf("%064x", 1),
		RuleVersion: "test-rules", PromptVersion: "test-prompt", AssessmentInput: []byte(`{"http_exchange_available":true}`),
	})
	if err != nil || !created || assessment == nil {
		t.Fatalf("创建模型评估失败：assessment=%+v created=%v err=%v", assessment, created, err)
	}
	completed, isolation, err := pg.CompleteTaskTargetHoneypotLLMAssessment(assessment.ID, db.TaskTargetHoneypotLLMAssessmentResult{
		Assessment: "suspected", Confidence: "medium",
		SupportingSignalIDs:     []string{"target_honeypot:service_observation"},
		RecommendedVerification: "independent_request", ReasonCode: "suspicious_behavior",
		AdversarialAnalysis: "当前响应与关联服务行为存在可复核差异，尚需同端点独立请求验证。",
	})
	if err != nil || completed == nil || completed.Assessment != "suspected" || isolation != nil {
		t.Fatalf("疑似评估应保留为端点疑点且不触发隔离：assessment=%+v isolation=%+v err=%v", completed, isolation, err)
	}
	shadowRisk, err := pg.RecordTaskTargetHoneypot(db.TaskTargetHoneypotInput{
		TaskID: taskRow.ID, AssetID: assetID, Port: 18448, Scheme: "https",
		Source: "detector", Signal: "service_observation", Confidence: "low",
	})
	if err != nil {
		t.Fatal(err)
	}
	shadowAssessment, created, err := pg.CreateTaskTargetHoneypotLLMAssessment(db.TaskTargetHoneypotLLMAssessmentInput{
		RiskID: shadowRisk.ID, TaskID: taskRow.ID, SummaryHash: fmt.Sprintf("%064x", 2),
		RuleVersion: "test-rules", PromptVersion: "test-prompt", AssessmentInput: []byte(`{"http_exchange_available":true}`),
	})
	if err != nil || !created || shadowAssessment == nil || shadowAssessment.State != db.TaskTargetHoneypotLLMAssessmentShadow {
		t.Fatalf("创建待展示模型评估失败：assessment=%+v created=%v err=%v", shadowAssessment, created, err)
	}
	task := taskFromPG(taskRow, nil, nil)
	s := &Server{m: &Manager{pg: pg, assets: assets, tasks: map[string]*Task{task.ID: task}}}

	type result struct {
		Items             []db.TaskTargetHoneypot                 `json:"items"`
		Total             int64                                   `json:"total"`
		AllTotal          int64                                   `json:"total_all"`
		Summary           db.TaskTargetHoneypotSummary            `json:"endpoint_summary"`
		EvaluationSummary *db.TaskTargetHoneypotEvaluationSummary `json:"evaluation_summary"`
	}
	read := func(filter string, page int) result {
		t.Helper()
		path := fmt.Sprintf("/api/tasks/%s/target-honeypots?include_summary=1&size=1&page=%d&filter=%s", task.ID, page, filter)
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.SetPathValue("id", task.ID)
		res := httptest.NewRecorder()
		s.taskTargetHoneypots(res, req)
		if res.Code != http.StatusOK {
			t.Fatalf("归档筛选 %s：HTTP %d，%s", filter, res.Code, res.Body.String())
		}
		var response result
		if err := json.NewDecoder(res.Body).Decode(&response); err != nil {
			t.Fatal(err)
		}
		return response
	}
	first, second, third := read("suspicious", 0), read("suspicious", 1), read("suspicious", 2)
	for _, response := range []result{first, second, third} {
		if response.Total != 3 || response.AllTotal != 5 || len(response.Items) != 1 ||
			response.Summary.Observed != 5 || response.Summary.Suspicious != 3 || response.Summary.Candidates != 1 || response.Summary.Pending != 4 {
			t.Fatalf("归档疑点分页或全量汇总不符：%+v", response)
		}
		if response.EvaluationSummary == nil || response.EvaluationSummary.LabeledEndpoints != 0 {
			t.Fatalf("空人工标注评测汇总缺失或非零：%+v", response.EvaluationSummary)
		}
	}
	seen := map[int64]struct{}{}
	for _, response := range []result{first, second, third} {
		seen[response.Items[0].ID] = struct{}{}
	}
	if len(seen) != 3 {
		t.Fatal("疑似筛选的三页返回了重复记录")
	}
	if _, included := seen[shadowRisk.ID]; included {
		t.Fatal("尚未展示的 shadow 模型裁定不应计入疑似蜜罐")
	}
	candidates := read("candidates", 0)
	if candidates.Total != 1 || len(candidates.Items) != 1 || candidates.Items[0].Signal != "service_observation" || candidates.Items[0].ID == shadowRisk.ID {
		t.Fatalf("归档普通候选筛选不符：%+v", candidates)
	}
	activeReq := httptest.NewRequest(http.MethodGet,
		fmt.Sprintf("/api/tasks/%s/target-honeypots?include_summary=1&size=10&view=active", task.ID), nil)
	activeReq.SetPathValue("id", task.ID)
	activeRes := httptest.NewRecorder()
	s.taskTargetHoneypots(activeRes, activeReq)
	if activeRes.Code != http.StatusOK {
		t.Fatalf("加载当前疑点失败：HTTP %d，%s", activeRes.Code, activeRes.Body.String())
	}
	var active result
	if err := json.NewDecoder(activeRes.Body).Decode(&active); err != nil {
		t.Fatal(err)
	}
	if active.Total != 3 || len(active.Items) != 3 || active.Summary.Suspicious != 3 || active.Summary.Candidates != 1 || active.Summary.Pending != 4 {
		t.Fatalf("模型疑似服务应进入当前线索，普通候选继续单独归类：%+v", active)
	}
	empty := read("unmapped_records", 0)
	if empty.Total != 0 || empty.AllTotal != 5 || len(empty.Items) != 0 {
		t.Fatalf("空筛选误返回记录或丢失全量计数：%+v", empty)
	}
}
