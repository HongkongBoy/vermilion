package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"github.com/wpsec/ARTEX-local/agent"
	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/notify"
	"github.com/wpsec/ARTEX-local/runner"
)

func TestTripHoneypotCancelsTaskBeforeAuditAvailability(t *testing.T) {
	engine := NewEngine(nil)
	task := &Task{ID: "42", AntiHoneypotEnabled: true}
	ctx := engine.execContextFor(context.Background(), task.ID)
	var revokedTaskID int64
	engine.SetRunnerTaskCloser(func(taskID int64) { revokedTaskID = taskID })

	err := engine.TripHoneypot(task, 9, "worker_runner", "runner_integrity", "classifier=environment_probe")
	if !errors.Is(err, ErrHoneypotAuditUnavailable) {
		t.Fatalf("TripHoneypot error=%v, want unavailable audit error", err)
	}
	if !engine.IsPaused(task.ID) {
		t.Fatal("honeypot signal did not pause the task")
	}
	if code, _, _, ok := agent.AbortReason(ctx); !ok || code != "honeypot_detected" {
		t.Fatalf("cancellation code=%q ok=%v, want honeypot_detected", code, ok)
	}
	if revokedTaskID != 42 {
		t.Fatalf("revoked task id=%d, want 42", revokedTaskID)
	}
}

func TestStopTaskClosesRunnerTaskBoundary(t *testing.T) {
	engine := NewEngine(nil)
	var closedTaskID int64
	engine.SetRunnerTaskCloser(func(taskID int64) { closedTaskID = taskID })
	engine.StopTask("42")
	if closedTaskID != 42 {
		t.Fatalf("closed task id=%d, want 42", closedTaskID)
	}
}

func TestAvoidTaskTargetHoneypotCreatesAndFansOutTaskNotification(t *testing.T) {
	pg := openSandboxIntegrationDB(t)
	ctx := context.Background()
	taskRow, err := pg.CreateTaskWithOptions("蜜罐通知集成测试", "验证自动规避通知", db.TaskCreateOptions{AntiHoneypotEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	assetID, err := pg.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL:    "https://127.0.0.1:18443",
		TaskID: taskRow.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	filter, err := json.Marshal(notify.Filter{TaskIDs: []int64{taskRow.ID}})
	if err != nil {
		t.Fatal(err)
	}
	channel := &db.NotificationChannel{
		Name:       "蜜罐通知集成测试",
		Kind:       notify.KindDingTalk,
		Mode:       db.NotifyModeRealtime,
		Config:     json.RawMessage(`{"webhook":"https://example.com/hook"}`),
		Filter:     filter,
		RatePerMin: 100,
	}
	channelID, err := pg.SaveNotificationChannel(ctx, channel)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM notification_events WHERE snapshot->>'task_id'=($1::bigint)::text`, taskRow.ID)
		_, _ = pg.Exec(`DELETE FROM notification_channels WHERE id=$1`, channelID)
		_ = pg.DeleteTask(taskRow.ID)
	})

	task := taskFromPG(taskRow, nil, nil)
	s := &Server{}
	result, err := s.avoidTaskTargetHoneypot(task, taskRow.ID, pg, db.TaskTargetHoneypotInput{
		TaskID: taskRow.ID, AssetID: assetID, Port: 18443, Scheme: "https",
		Source: "detector", Signal: "interaction_trap", Confidence: "high",
	}, "automatic_high_confidence_signal")
	if err != nil || result == nil || !result.AvoidanceApplied {
		t.Fatalf("自动规避 result=%+v err=%v", result, err)
	}
	if _, _, err := pg.FanOutPendingEvents(ctx, 100); err != nil {
		t.Fatal(err)
	}
	var deliveries int
	if err := pg.QueryRowContext(ctx, `SELECT count(*)
	FROM notification_deliveries delivery
	JOIN notification_events event ON event.id=delivery.event_id
	WHERE delivery.channel_id=$1
	  AND event.kind=$2
	  AND event.snapshot->>'task_id'=($3::bigint)::text`, channelID, notify.EventTaskHoneypotDetected, taskRow.ID).Scan(&deliveries); err != nil {
		t.Fatal(err)
	}
	if deliveries != 1 {
		t.Fatalf("自动规避应创建一条蜜罐告警投递，得到 %d 条", deliveries)
	}
}

func TestTaskTargetHoneypotNotificationSummaryReflectsEvidence(t *testing.T) {
	high := taskTargetHoneypotNotificationSummary([]taskTargetHoneypotNotificationContext{{
		Protocol: "redis", Scheme: "tcp", Confidence: "high", Status: db.TaskTargetHoneypotStatusIsolated,
	}})
	if want := "根据蜜罐线索，证实该资产为 Redis 蜜罐服务，高交互，已隔离。"; high != want {
		t.Fatalf("高交互告警=%q，期望 %q", high, want)
	}

	low := taskTargetHoneypotNotificationSummary([]taskTargetHoneypotNotificationContext{{
		Protocol: "", Scheme: "https", Confidence: "low", Status: db.TaskTargetHoneypotStatusAvoided,
	}})
	if want := "根据蜜罐线索，证实该资产为 HTTPS 蜜罐服务，低交互，已规避。"; low != want {
		t.Fatalf("低交互告警=%q，期望 %q", low, want)
	}

	unknownProtocol := taskTargetHoneypotNotificationSummary([]taskTargetHoneypotNotificationContext{{
		Scheme: "tcp", Confidence: "medium", Status: db.TaskTargetHoneypotStatusAvoided,
	}})
	if want := "根据蜜罐线索，证实该资产为 TCP 蜜罐服务，低交互，已规避。"; unknownProtocol != want {
		t.Fatalf("通用 TCP 告警=%q，期望 %q", unknownProtocol, want)
	}
}

func TestCreateTaskCanOptOutOfSystemHoneypotPolicy(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	previous := s.m.AntiHoneypotEnabled()
	t.Cleanup(func() {
		if err := s.m.pg.SetBool(settingAntiHoneypotEnabled, previous); err != nil {
			t.Errorf("恢复系统蜜罐策略失败: %v", err)
		}
	})
	if err := s.m.pg.SetBool(settingAntiHoneypotEnabled, true); err != nil {
		t.Fatal(err)
	}
	response := request(http.MethodPost, "/api/tasks", `{"description":"fixture target","goal":"verify policy snapshot","honeypot_avoidance_enabled":false}`)
	if response.Code != http.StatusCreated {
		t.Fatalf("显式关闭任务级蜜罐对抗策略应创建成功，status=%d body=%s", response.Code, response.Body)
	}
	var created struct {
		ID                string `json:"id"`
		HoneypotAvoidance bool   `json:"honeypot_avoidance_enabled"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil {
		t.Fatalf("解析任务创建结果失败: %v", err)
	}
	id, err := strconv.ParseInt(created.ID, 10, 64)
	if err != nil || id <= 0 {
		t.Fatalf("创建任务未返回有效 id: %q err=%v", created.ID, err)
	}
	t.Cleanup(func() {
		if err := s.m.pg.DeleteTask(id); err != nil {
			t.Errorf("清理测试任务失败: %v", err)
		}
	})
	if created.HoneypotAvoidance {
		t.Fatal("任务显式关闭后仍继承了系统蜜罐策略")
	}

	if err := s.m.pg.SetBool(settingAntiHoneypotEnabled, false); err != nil {
		t.Fatal(err)
	}
	rejected := request(http.MethodPost, "/api/tasks", `{"description":"fixture target","goal":"verify policy boundary","honeypot_avoidance_enabled":true}`)
	if rejected.Code != http.StatusBadRequest {
		t.Fatalf("系统未启用时任务不能单独开启蜜罐策略，status=%d body=%s", rejected.Code, rejected.Body)
	}
}

func TestTaskSecurityAndHoneypotCollectionsArePaged(t *testing.T) {
	pg := openSandboxIntegrationDB(t)
	taskRow, err := pg.CreateTaskWithOptions("任务集合分页测试", "验证安全事件与蜜罐记录分页", db.TaskCreateOptions{AntiHoneypotEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(taskRow.ID) })
	assetID, err := pg.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://127.0.0.1:18444", TaskID: taskRow.ID})
	if err != nil {
		t.Fatal(err)
	}
	for _, detail := range []string{
		"category=scope/host=fixture.local/port=443",
		"category=intercept/host=fixture.local/port=443",
		"category=protected_destination/host=fixture.local/port=443",
	} {
		if _, err := pg.AppendTaskSecurityEvent(db.TaskSecurityEventInput{
			TaskID: taskRow.ID, Source: "sandbox_egress", EventType: "sandbox_egress_denied", Severity: "warning", Detail: detail,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pg.AppendTaskSecurityEvent(db.TaskSecurityEventInput{
		TaskID: taskRow.ID, Source: "target_asset", EventType: "target_honeypot_avoided", Severity: "warning", Detail: "classification=fixture",
	}); err != nil {
		t.Fatal(err)
	}
	for _, port := range []int{18444, 19444, 20444} {
		if _, err := pg.RecordTaskTargetHoneypot(db.TaskTargetHoneypotInput{
			TaskID: taskRow.ID, AssetID: assetID, Port: port, Scheme: "https",
			Source: "detector", Signal: "inconsistent_service", Confidence: "medium",
		}); err != nil {
			t.Fatal(err)
		}
	}
	task := taskFromPG(taskRow, nil, nil)
	s := &Server{m: &Manager{pg: pg, assets: pg.Assets(), tasks: map[string]*Task{task.ID: task}}}

	securityReq := httptest.NewRequest(http.MethodGet, "/api/tasks/"+task.ID+"/security-events?page=1&size=1&environment_only=true", nil)
	securityReq.SetPathValue("id", task.ID)
	securityRes := httptest.NewRecorder()
	s.taskSecurityEvents(securityRes, securityReq)
	if securityRes.Code != http.StatusOK {
		t.Fatalf("安全事件分页 status=%d body=%s", securityRes.Code, securityRes.Body.String())
	}
	var securityPage struct {
		Events []db.TaskSecurityEvent `json:"events"`
		Page   int                    `json:"page"`
		Size   int                    `json:"size"`
		Total  int64                  `json:"total"`
	}
	if err := json.NewDecoder(securityRes.Body).Decode(&securityPage); err != nil {
		t.Fatal(err)
	}
	if securityPage.Page != 1 || securityPage.Size != 1 || securityPage.Total != 3 || len(securityPage.Events) != 1 {
		t.Fatalf("安全事件分页=%+v，期望 page=1 size=1 total=3 events=1", securityPage)
	}

	honeypotReq := httptest.NewRequest(http.MethodGet, "/api/tasks/"+task.ID+"/target-honeypots?page=1&size=1", nil)
	honeypotReq.SetPathValue("id", task.ID)
	honeypotRes := httptest.NewRecorder()
	s.taskTargetHoneypots(honeypotRes, honeypotReq)
	if honeypotRes.Code != http.StatusOK {
		t.Fatalf("蜜罐记录分页 status=%d body=%s", honeypotRes.Code, honeypotRes.Body.String())
	}
	var honeypotPage struct {
		Items []db.TaskTargetHoneypot `json:"items"`
		Page  int                     `json:"page"`
		Size  int                     `json:"size"`
		Total int64                   `json:"total"`
	}
	if err := json.NewDecoder(honeypotRes.Body).Decode(&honeypotPage); err != nil {
		t.Fatal(err)
	}
	if honeypotPage.Page != 1 || honeypotPage.Size != 1 || honeypotPage.Total != 3 || len(honeypotPage.Items) != 1 {
		t.Fatalf("蜜罐记录分页=%+v，期望 page=1 size=1 total=3 items=1", honeypotPage)
	}
	if honeypotPage.Items[0].TaskID != taskRow.ID {
		t.Fatalf("蜜罐记录任务 id=%d，期望 %d", honeypotPage.Items[0].TaskID, taskRow.ID)
	}

	risks, err := pg.ListTaskTargetHoneypots(taskRow.ID)
	if err != nil || len(risks) != 3 {
		t.Fatalf("读取蜜罐记录以验证状态视图：记录数=%d err=%v", len(risks), err)
	}
	riskByPort := make(map[int64]*db.TaskTargetHoneypot, len(risks))
	for _, risk := range risks {
		riskByPort[int64(*risk.Port)] = risk
	}
	if _, err := pg.ResolveTaskTargetHoneypot(taskRow.ID, riskByPort[18444].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.IsolateTaskTargetHoneypot(taskRow.ID, riskByPort[19444].ID); err != nil {
		t.Fatal(err)
	}

	readView := func(view string, page int) struct {
		Items    []db.TaskTargetHoneypot `json:"items"`
		Page     int                     `json:"page"`
		Total    int64                   `json:"total"`
		AllTotal int64                   `json:"total_all"`
	} {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/tasks/%s/target-honeypots?page=%d&size=1&view=%s", task.ID, page, view), nil)
		req.SetPathValue("id", task.ID)
		res := httptest.NewRecorder()
		s.taskTargetHoneypots(res, req)
		if res.Code != http.StatusOK {
			t.Fatalf("蜜罐视图 %q 第 %d 页 status=%d body=%s", view, page, res.Code, res.Body.String())
		}
		var result struct {
			Items    []db.TaskTargetHoneypot `json:"items"`
			Page     int                     `json:"page"`
			Total    int64                   `json:"total"`
			AllTotal int64                   `json:"total_all"`
		}
		if err := json.NewDecoder(res.Body).Decode(&result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	activePage := readView("active", 0)
	if activePage.Total != 1 || activePage.AllTotal != 3 || len(activePage.Items) != 1 || activePage.Items[0].Port == nil || *activePage.Items[0].Port != 20444 {
		t.Fatalf("当前线索视图=%+v，期望只包含 20444 端口的可疑记录", activePage)
	}
	handledPage0 := readView("handled", 0)
	handledPage1 := readView("handled", 1)
	if handledPage0.Total != 2 || handledPage1.Total != 2 || handledPage0.AllTotal != 3 || handledPage1.AllTotal != 3 || len(handledPage0.Items) != 1 || len(handledPage1.Items) != 1 {
		t.Fatalf("已处置分页 totals/items 不独立：第 0 页=%+v，第 1 页=%+v", handledPage0, handledPage1)
	}
	if handledPage0.Items[0].ID == handledPage1.Items[0].ID {
		t.Fatalf("已处置分页重复返回记录 %d", handledPage0.Items[0].ID)
	}

	invalidViewReq := httptest.NewRequest(http.MethodGet, "/api/tasks/"+task.ID+"/target-honeypots?view=unknown", nil)
	invalidViewReq.SetPathValue("id", task.ID)
	invalidViewRes := httptest.NewRecorder()
	s.taskTargetHoneypots(invalidViewRes, invalidViewReq)
	if invalidViewRes.Code != http.StatusBadRequest {
		t.Fatalf("无效蜜罐视图 status=%d，期望 400", invalidViewRes.Code)
	}
}

func TestTaskHoneypotAuditGroupsPathsAndShowsCompletedReview(t *testing.T) {
	pg := openSandboxIntegrationDB(t)
	taskRow, err := pg.CreateTaskWithOptions("端点审计测试", "fixture", db.TaskCreateOptions{AntiHoneypotEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(taskRow.ID) })
	store := pg.Exploration(taskRow.ExplorationID)
	addRisk := func(path string, port int) *db.TaskTargetHoneypot {
		t.Helper()
		assetID, err := pg.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
			URL: fmt.Sprintf("https://fixture.invalid:%d/%s", port, path), TaskID: taskRow.ID,
		})
		if err != nil {
			t.Fatal(err)
		}
		risk, err := pg.RecordTaskTargetHoneypot(db.TaskTargetHoneypotInput{
			TaskID: taskRow.ID, AssetID: assetID, Port: port, Scheme: "https",
			Source: "detector", Signal: "service_observation", Confidence: "low",
		})
		if err != nil {
			t.Fatal(err)
		}
		return risk
	}
	addRisk("one", 14443)
	reviewed := addRisk("two", 14443)
	other := addRisk("one", 24443)

	verifyID, err := store.AddNode(db.KindIntent, map[string]any{"target_honeypot_risk_id": reviewed.ID},
		0, "done", "planner", []int64{reviewed.AssetID})
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range []db.Activity{
		{Kind: "tool_use", ToolUseID: "review-1", Detail: fmt.Sprintf(`{"risk_id":%d,"verification_intent_id":%d,"verdict":"inconclusive"}`, reviewed.ID, verifyID)},
		{Kind: "tool_result", ToolUseID: "review-1", Detail: fmt.Sprintf(`{"risk_id":%d,"status":"suspected","verdict":"inconclusive"}`, reviewed.ID)},
		{Kind: "tool_result", ToolUseID: "unpaired", Detail: fmt.Sprintf(`{"risk_id":%d,"status":"suspected","verdict":"inconclusive"}`, other.ID)},
	} {
		event.Worker, event.Tool = "planner", "review_target_honeypot"
		if _, err := store.AppendActivity(event); err != nil {
			t.Fatal(err)
		}
	}
	for _, result := range []db.Activity{
		{Kind: "result", Worker: "work#1", NodeID: &verifyID, InputTokens: new(100), OutputTokens: new(12), CacheReadTokens: new(75)},
		{Kind: "result", Worker: "planner", InputTokens: new(200), OutputTokens: new(35), CacheWriteTokens: new(20)},
		{Kind: "usage", Worker: "work#1", NodeID: &verifyID, InputTokens: new(100), OutputTokens: new(12), CacheReadTokens: new(75)},
	} {
		if _, err := store.AppendActivity(result); err != nil {
			t.Fatal(err)
		}
	}

	task := taskFromPG(taskRow, nil, nil)
	s := &Server{m: &Manager{pg: pg, assets: pg.Assets(), tasks: map[string]*Task{task.ID: task}}}
	req := httptest.NewRequest(http.MethodGet, "/api/tasks/"+task.ID+"/target-honeypots?size=1&include_summary=1&q=two", nil)
	req.SetPathValue("id", task.ID)
	res := httptest.NewRecorder()
	s.taskTargetHoneypots(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("蜜罐审计 status=%d body=%s", res.Code, res.Body.String())
	}
	var result struct {
		Summary db.TaskTargetHoneypotSummary      `json:"endpoint_summary"`
		Items   []taskTargetHoneypotDTO           `json:"items"`
		Usage   []db.TaskTargetHoneypotTokenUsage `json:"token_usage"`
	}
	if err := json.NewDecoder(res.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	want := db.TaskTargetHoneypotSummary{Observed: 2, Candidates: 2, Pending: 2, Inconclusive: 1}
	if result.Summary != want {
		t.Fatalf("端点汇总应跨搜索和分页对同一服务去重：got %+v want %+v", result.Summary, want)
	}
	if len(result.Items) != 1 || result.Items[0].ID != reviewed.ID {
		t.Fatalf("搜索结果应保留原始线索：%+v", result.Items)
	}
	if audit := result.Items[0].ReviewAudit; audit == nil || audit.Verdict != "inconclusive" || audit.VerificationIntentID != verifyID {
		t.Fatalf("缺少已完成复核的意图引用：%+v", audit)
	}
	if len(result.Usage) != 2 ||
		result.Usage[0] != (db.TaskTargetHoneypotTokenUsage{Group: "planner_shared", InputTokens: 200, OutputTokens: 35, CacheWriteTokens: 20}) ||
		result.Usage[1] != (db.TaskTargetHoneypotTokenUsage{Group: "verification", InputTokens: 100, OutputTokens: 12, CacheReadTokens: 75}) {
		t.Fatalf("Token 汇总应区分共享规划和核验子意图，忽略累计记录：%+v", result.Usage)
	}
	if _, err := pg.ResolveTaskTargetHoneypot(taskRow.ID, reviewed.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.RestoreTaskTargetHoneypot(taskRow.ID, reviewed.ID); err != nil {
		t.Fatal(err)
	}
	summary, audits, err := pg.TaskTargetHoneypotAudit(taskRow.ID)
	if err != nil || summary.Inconclusive != 0 || len(audits) != 0 {
		t.Fatalf("恢复待核验后不应展示旧复核：summary=%+v audits=%+v err=%v", summary, audits, err)
	}
}

func TestTripHoneypotLeavesDisabledTaskRunning(t *testing.T) {
	engine := NewEngine(nil)
	task := &Task{ID: "42"}
	ctx := engine.execContextFor(context.Background(), task.ID)

	if err := engine.TripHoneypot(task, 9, "worker_runner", "runner_integrity", "classifier=environment_probe"); err != nil {
		t.Fatal(err)
	}
	if engine.IsPaused(task.ID) || ctx.Err() != nil {
		t.Fatal("禁用的蜜罐识别与规避策略改变了任务执行")
	}
}

func TestTargetHoneypotPortUsesObservedOrProtocolDefaultPort(t *testing.T) {
	tests := []struct {
		name    string
		target  string
		want    int
		wantErr bool
	}{
		{name: "http default", target: "http://192.0.2.10/", want: 80},
		{name: "https default", target: "https://192.0.2.10/", want: 443},
		{name: "explicit port", target: "https://192.0.2.10:8443/path", want: 8443},
		{name: "invalid protocol", target: "ftp://192.0.2.10/", wantErr: true},
		{name: "invalid port", target: "https://192.0.2.10:99999/", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := targetHoneypotPort(tt.target)
			if (err != nil) != tt.wantErr {
				t.Fatalf("targetHoneypotPort(%q) error=%v, wantErr=%v", tt.target, err, tt.wantErr)
			}
			if !tt.wantErr && got != tt.want {
				t.Fatalf("targetHoneypotPort(%q)=%d, want %d", tt.target, got, tt.want)
			}
		})
	}
}

func TestRestoreTaskTargetHoneypotHandlerReopensRiskAndRecordsAudit(t *testing.T) {
	pg := openSandboxIntegrationDB(t)
	taskRow, err := pg.CreateTaskWithOptions("蜜罐恢复接口测试", "验证误操作恢复", db.TaskCreateOptions{AntiHoneypotEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(taskRow.ID) })
	assetID, err := pg.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL: "https://127.0.0.1:18499", TaskID: taskRow.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	risk, err := pg.RecordTaskTargetHoneypot(db.TaskTargetHoneypotInput{
		TaskID: taskRow.ID, AssetID: assetID, Port: 18499, Scheme: "https",
		Source: "detector", Signal: "inconsistent_service", Confidence: "low",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.IsolateTaskTargetHoneypot(taskRow.ID, risk.ID); err != nil {
		t.Fatal(err)
	}

	task := taskFromPG(taskRow, nil, nil)
	s := &Server{m: &Manager{pg: pg, assets: pg.Assets(), tasks: map[string]*Task{task.ID: task}}}
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/restore/target-honeypots/1/restore", nil)
	req.SetPathValue("id", task.ID)
	req.SetPathValue("riskID", strconv.FormatInt(risk.ID, 10))
	res := httptest.NewRecorder()
	s.restoreTaskTargetHoneypot(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("restore status=%d body=%s", res.Code, res.Body.String())
	}
	var restored db.TaskTargetHoneypot
	if err := json.NewDecoder(res.Body).Decode(&restored); err != nil {
		t.Fatal(err)
	}
	if restored.ID != risk.ID || restored.Status != db.TaskTargetHoneypotStatusSuspected {
		t.Fatalf("restored response=%+v", restored)
	}
	var ruleEnabled bool
	if err := pg.QueryRow(`SELECT enabled FROM task_intercept_rules WHERE id=$1`, *restored.BlockRuleID).Scan(&ruleEnabled); err != nil {
		t.Fatal(err)
	}
	if ruleEnabled {
		t.Fatal("restoring an isolated risk must disable its endpoint rule")
	}
	var auditCount int
	if err := pg.QueryRow(`SELECT count(*) FROM task_security_events WHERE task_id=$1 AND event_type='target_honeypot_restored'`, taskRow.ID).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if auditCount != 1 {
		t.Fatalf("restore audit events=%d, want 1", auditCount)
	}
}

func TestTripHoneypotPersistsTaskLocalPausePostgresIntegration(t *testing.T) {
	pg := openSandboxIntegrationDB(t)
	createTask := func() (*db.Task, *Task) {
		t.Helper()
		row, err := pg.CreateTaskWithOptions("fixture", "verify cancellation", db.TaskCreateOptions{AntiHoneypotEnabled: true})
		if err != nil {
			t.Fatal(err)
		}
		return row, taskFromPG(row, nil, nil)
	}
	aRow, a := createTask()
	bRow, b := createTask()
	engine := NewEngine(&Manager{pg: pg, tasks: map[string]*Task{a.ID: a, b.ID: b}})
	first, cancelFirst := context.WithCancel(engine.execContextFor(t.Context(), a.ID))
	defer cancelFirst()
	second, cancelSecond := context.WithCancel(engine.execContextFor(t.Context(), a.ID))
	defer cancelSecond()
	other := engine.execContextFor(t.Context(), b.ID)
	closed := 0
	engine.SetRunnerTaskCloserWithCause(func(taskID int64, cause string) error {
		closed++
		if taskID != aRow.ID || cause != runner.TaskDestructionCauseHoneypotDetected {
			t.Errorf("Runner closure=(%d, %q), want task %d with integrity cause", taskID, cause, aRow.ID)
		}
		for _, ctx := range []context.Context{first, second} {
			if code, _, _, ok := agent.AbortReason(ctx); !ok || code != "honeypot_detected" {
				t.Errorf("parallel Worker cancellation at Runner closure: code=%q ok=%v", code, ok)
			}
		}
		return nil
	})
	if err := engine.TripHoneypot(a, 0, "worker_runner", db.SecurityEventRunnerIntegrity, "classifier=fixture"); err != nil {
		t.Fatal(err)
	}
	if closed != 1 || !a.lifecycleSnapshot().Paused || !engine.IsPaused(a.ID) || engine.execContextFor(t.Context(), a.ID).Err() == nil {
		t.Fatalf("affected task is still executing or accepts new work, closure calls=%d", closed)
	}
	if b.lifecycleSnapshot().Paused || engine.IsPaused(b.ID) || other.Err() != nil {
		t.Fatal("unrelated task was paused or cancelled")
	}
	for _, task := range []struct {
		id     int64
		paused bool
	}{{aRow.ID, true}, {bRow.ID, false}} {
		stored, err := pg.GetTask(task.id)
		if err != nil || stored == nil || stored.Paused != task.paused {
			t.Fatalf("task %d persisted pause: got %v, err=%v, want %v", task.id, stored, err, task.paused)
		}
	}
	events, err := pg.ListTaskSecurityEvents(aRow.ID, 10)
	if err != nil || len(events) != 2 {
		t.Fatalf("affected task audit events=%d, err=%v", len(events), err)
	}
	var anomalyRecorded, releaseConfirmed bool
	for _, event := range events {
		if event.TaskID != aRow.ID || event.Source != "worker_runner" {
			t.Fatalf("unexpected task or source in audit event: %+v", event)
		}
		switch event.EventType {
		case db.SecurityEventRunnerIntegrity:
			anomalyRecorded = event.Severity == "critical" && event.Detail == "classifier=fixture"
		case "runner_integrity_released":
			releaseConfirmed = event.Severity == "info" && event.Detail == "classification=runner_cleanup_confirmed"
		}
	}
	if !anomalyRecorded || !releaseConfirmed {
		t.Fatalf("missing integrity anomaly or cleanup confirmation: %+v", events)
	}
	if events, err := pg.ListTaskSecurityEvents(bRow.ID, 10); err != nil || len(events) != 0 {
		t.Fatalf("unrelated task audit events=%d, err=%v", len(events), err)
	}
}

func TestRunnerIntegrityPausePersistenceFailureSurvivesRestart(t *testing.T) {
	pg := openSandboxIntegrationDB(t)
	if writer := os.Getenv("ARTEX_TEST_INTEGRITY_WRITER"); writer != "" {
		id, err := strconv.ParseInt(writer, 10, 64)
		if err != nil || id <= 0 {
			t.Fatal("完整性恢复测试的任务编号无效")
		}
		row, err := pg.GetTask(id)
		if err != nil || row == nil || row.Description != "持久化恢复检查" || !row.AntiHoneypotEnabled || row.Paused {
			t.Fatal("无法确认本次测试任务")
		}
		task := taskFromPG(row, nil, nil)
		m := &Manager{pg: pg, tasks: map[string]*Task{task.ID: task}}
		engine := NewEngine(m)
		engine.SetRunnerTaskCloserWithCause(func(int64, string) error { return nil })
		if err := engine.TripHoneypot(task, 0, "worker_runner", "runner_rootfs_invalid", "classification=rootfs_writable"); err == nil {
			t.Fatal("暂停写入失败时应向调用方报告处置未完成")
		}
		if !engine.IsPaused(task.ID) || !engine.integrityPausePending(task.ID) {
			t.Fatal("暂停写入失败后控制面应保留内存暂停和待处置标记")
		}
		return
	}
	row, err := pg.CreateTaskWithOptions("持久化恢复检查", "验证完整性异常暂停", db.TaskCreateOptions{AntiHoneypotEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := pg.DeleteTask(row.ID); err != nil {
			t.Error(err)
		}
	})

	functionName := fmt.Sprintf("test_integrity_pause_%d", row.ID)
	if _, err := pg.Exec(fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $body$
BEGIN
	IF NEW.id = %d AND NEW.paused THEN
		RAISE EXCEPTION 'synthetic integrity pause failure';
	END IF;
	RETURN NEW;
END $body$`, functionName, row.ID)); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(fmt.Sprintf(`CREATE TRIGGER %s BEFORE UPDATE OF paused ON tasks
FOR EACH ROW EXECUTE FUNCTION %s()`, functionName, functionName)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := pg.Exec(fmt.Sprintf("DROP TRIGGER IF EXISTS %s ON tasks", functionName)); err != nil {
			t.Error(err)
		}
		if _, err := pg.Exec(fmt.Sprintf("DROP FUNCTION IF EXISTS %s()", functionName)); err != nil {
			t.Error(err)
		}
	})

	// 写入进程退出后，恢复过程只能依赖数据库。不能继承应用库配置，否则 TestMain 会等待父进程持有的锁。
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	taskID := strconv.FormatInt(row.ID, 10)
	writeCtx, stop := context.WithTimeout(t.Context(), 45*time.Second)
	defer stop()
	cmd := exec.CommandContext(writeCtx, binary, "-test.run=^"+t.Name()+"$", "-test.timeout=40s")
	cmd.Env = []string{
		"ARTEX_CONFIG=" + os.DevNull, "HOME=" + t.TempDir(), "TMPDIR=" + os.TempDir(),
		"ARTEX_TEST_PG_DSN=" + os.Getenv("ARTEX_TEST_PG_DSN"), "ARTEX_TEST_INTEGRITY_WRITER=" + taskID,
	}
	if err := cmd.Run(); err != nil {
		t.Fatalf("完整性事件写入进程失败，err=%v", err)
	}
	before, err := pg.GetTask(row.ID)
	if err != nil || before == nil || before.Paused {
		t.Fatal("没有复现任务暂停写入失败")
	}
	if pending, err := pg.TaskRunnerIntegrityReleasePending(t.Context(), row.ID); err != nil || !pending {
		t.Fatalf("回收成功不能抹去未持久化暂停对应的待处置记录: pending=%v err=%v", pending, err)
	}
	if released, err := pg.TaskSandboxRunnerReleased(row.ID); err != nil || !released {
		t.Fatalf("测试要求确认 Runner 回收成功，released=%v err=%v", released, err)
	}

	checkRestore := func(writable bool) {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		m := &Manager{pg: pg, tasks: make(map[string]*Task)}
		s := &Server{m: m, engine: NewEngine(m), ctx: ctx, cancel: cancel}
		defer s.Close()
		s.restoreTaskRuntimes()
		restored, found := m.Task(taskID)
		stored, err := pg.GetTask(row.ID)
		if !found || err != nil || stored == nil || stored.Paused != writable || stored.Queued ||
			!s.engine.IsPaused(taskID) || !s.engine.integrityPausePending(taskID) {
			t.Fatalf("恢复后暂停状态异常，可写=%v，found=%v err=%v", writable, found, err)
		}
		state := restored.lifecycleSnapshot()
		execution := s.engine.execContextFor(t.Context(), taskID)
		if (writable && !state.Paused) || state.Queued || !errors.Is(context.Cause(execution), agent.AbortPausedRaceGuard) {
			t.Fatalf("恢复后未阻止任务重新执行，可写=%v", writable)
		}
		if pending, err := pg.TaskRunnerIntegrityReleasePending(t.Context(), row.ID); err != nil || !pending {
			t.Fatal("恢复暂停不应自动确认完整性处置")
		}
	}
	checkRestore(false)
	if _, err := pg.Exec(fmt.Sprintf("DROP TRIGGER %s ON tasks", functionName)); err != nil {
		t.Fatal(err)
	}
	checkRestore(true)
}
