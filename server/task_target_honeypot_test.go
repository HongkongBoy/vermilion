package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/wpsec/ARTEX-local/agent"
	"github.com/wpsec/ARTEX-local/db"
)

func TestTargetHoneypotDetectorRiskSignalUsesReviewOnlyObservation(t *testing.T) {
	for _, original := range []agent.TargetHoneypotSignal{
		{TaskID: 3, IntentID: 4, AssetID: 5, Port: 443, Scheme: "https", Signal: "deception_fingerprint", Confidence: "low"},
		{TaskID: 3, IntentID: 4, AssetID: 5, Port: 8080, Scheme: "http", Signal: "interaction_trap", Confidence: "medium"},
		{TaskID: 3, IntentID: 4, AssetID: 5, Port: 9443, Scheme: "https", Signal: "malicious_file_delivery", Confidence: "high"},
	} {
		got := targetHoneypotDetectorRiskSignal(original)
		if got.Signal != "service_observation" || got.Confidence != "low" {
			t.Fatalf("detector risk signal=%+v, want service_observation/low", got)
		}
		if got.TaskID != original.TaskID || got.IntentID != original.IntentID || got.AssetID != original.AssetID ||
			got.Port != original.Port || got.Scheme != original.Scheme {
			t.Fatalf("detector risk signal lost endpoint context: %+v", got)
		}
	}
}

func TestTaskTargetHoneypotReadErrorIncludesReadStage(t *testing.T) {
	response := httptest.NewRecorder()
	writeTaskTargetHoneypotReadError(response, errors.New("database unavailable"), "线索列表")
	if response.Code != http.StatusInternalServerError {
		t.Fatalf("HTTP status=%d, want %d", response.Code, http.StatusInternalServerError)
	}
	if !strings.Contains(response.Body.String(), "蜜罐记录读取失败（线索列表）") {
		t.Fatalf("response=%s, missing read-stage error", response.Body.String())
	}
	if strings.Contains(response.Body.String(), "database unavailable") {
		t.Fatalf("response leaked internal error: %s", response.Body.String())
	}
}

func TestPersistTargetHoneypotFeatureSnapshotAddsTaskScopedAssetContext(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	defer m.Close()

	task, err := m.CreateTask("蜜罐资产特征快照", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	taskID, err := parseTaskID(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Assets().AddAgentScope(taskID, "ip", "127.0.0.1", "fixture authorization", "manual"); err != nil {
		t.Fatalf("declare task asset scope: %v", err)
	}
	statusCode := 200
	contentLength := int64(1536)
	assetID, err := m.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL: "https://127.0.0.1:9446", IP: "127.0.0.1", TaskID: taskID,
		PageTitle: "private fixture title", Technologies: []string{"private fixture technology"},
		StatusCode: &statusCode, ContentLength: &contentLength,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM assets WHERE id=$1`, assetID) })
	otherAssetID, err := m.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL: "https://127.0.0.1:9447", IP: "127.0.0.1", TaskID: taskID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM assets WHERE id=$1`, otherAssetID) })
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "scoped snapshot fixture"}, 1, []int64{assetID, otherAssetID}, "test")
	if err != nil {
		t.Fatal(err)
	}
	port := 9446
	risk, err := m.pg.RecordTaskTargetHoneypot(db.TaskTargetHoneypotInput{
		TaskID: taskID, AssetID: assetID, IntentID: intentID, Port: port, Scheme: "https",
		Source: "worker", Signal: "service_observation", Confidence: "low",
	})
	if err != nil {
		t.Fatal(err)
	}
	signal := agent.TargetHoneypotSignal{
		TaskID: taskID, IntentID: intentID, AssetID: assetID, Port: port, Scheme: "https",
		Signal: "service_observation", Confidence: "low",
	}
	server := &Server{m: m}
	wrongAssetSignal := signal
	wrongAssetSignal.AssetID = otherAssetID
	if err := server.persistTargetHoneypotFeatureSnapshot(taskID, risk.ID, "worker", wrongAssetSignal, nil); !errors.Is(err, db.ErrTaskTargetHoneypotInvalid) {
		t.Fatalf("snapshot must reject an asset that differs from its risk record: %v", err)
	}
	if err := server.persistTargetHoneypotFeatureSnapshot(taskID, risk.ID, "worker", signal, nil); err != nil {
		t.Fatalf("persist task-scoped feature snapshot: %v", err)
	}

	var raw []byte
	if err := m.pg.QueryRow(`
		SELECT features FROM task_target_honeypot_feature_snapshots
		WHERE task_id=$1 AND risk_id=$2 ORDER BY id DESC LIMIT 1`, taskID, risk.ID).Scan(&raw); err != nil {
		t.Fatalf("read persisted feature snapshot: %v", err)
	}
	var snapshot targetHoneypotFeatureVector
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		t.Fatalf("decode persisted feature snapshot: %v", err)
	}
	if snapshot.Asset == nil || snapshot.Asset.PageTitleSHA256 != targetHoneypotFeatureStringHash("private fixture title") ||
		len(snapshot.Asset.TechnologiesSHA256) != 1 || snapshot.Asset.ObservedHTTPStatus != statusCode ||
		snapshot.Asset.ObservedHTTPContentLen != contentLength {
		t.Fatalf("persisted snapshot is missing task asset features: %+v", snapshot.Asset)
	}
}

func TestCorroboratesTargetHoneypotSignal(t *testing.T) {
	port := 443
	baselineIntentID := int64(10)
	baseline := &db.TaskTargetHoneypot{
		AssetID: 91, Port: &port, Scheme: "https", IntentID: &baselineIntentID, Source: "detector", Signal: "deception_fingerprint",
		Confidence: "low", Status: db.TaskTargetHoneypotStatusSuspected,
	}
	valid := db.TaskTargetHoneypotInput{
		AssetID: 91, Port: 443, Scheme: "https", IntentID: 11, Source: "worker",
		Signal: "interaction_trap", Confidence: "medium",
	}
	if !corroboratesTargetHoneypotSignal(baseline, valid) {
		t.Fatal("independent detector and Worker evidence must corroborate")
	}
	inconsistent := valid
	inconsistent.Signal = "inconsistent_service"
	if !corroboratesTargetHoneypotSignal(baseline, inconsistent) {
		t.Fatal("distinct Worker behavior category must corroborate a detector clue")
	}
	workerPrevious := *baseline
	workerPrevious.Source = "worker"
	workerPrevious.Confidence = "medium"
	workerPrevious.Signal = "interaction_trap"
	workerIntentID := int64(10)
	workerPrevious.IntentID = &workerIntentID
	sameIntentID := int64(11)
	workerCurrent := db.TaskTargetHoneypotInput{
		AssetID: 91, Port: 443, Scheme: "https", IntentID: 11, Source: "detector",
		Signal: "deception_fingerprint", Confidence: "low",
	}
	if !corroboratesTargetHoneypotSignal(&workerPrevious, workerCurrent) {
		t.Fatal("evidence order must not affect corroboration")
	}

	tests := []struct {
		name     string
		previous *db.TaskTargetHoneypot
		current  db.TaskTargetHoneypotInput
	}{
		{"repeated signal", baseline, db.TaskTargetHoneypotInput{AssetID: 91, Port: 443, Scheme: "https", IntentID: 11, Source: "worker", Signal: "deception_fingerprint", Confidence: "medium"}},
		{"different endpoint", baseline, db.TaskTargetHoneypotInput{AssetID: 91, Port: 8443, Scheme: "https", IntentID: 11, Source: "worker", Signal: "interaction_trap", Confidence: "medium"}},
		{"same source", baseline, db.TaskTargetHoneypotInput{AssetID: 91, Port: 443, Scheme: "https", Source: "detector", Signal: "interaction_trap", Confidence: "medium"}},
		{"missing previous intent", &db.TaskTargetHoneypot{AssetID: 91, Port: &port, Scheme: "https", Source: "detector", Signal: "deception_fingerprint", Confidence: "low", Status: db.TaskTargetHoneypotStatusSuspected}, valid},
		{"missing current intent", baseline, db.TaskTargetHoneypotInput{AssetID: 91, Port: 443, Scheme: "https", Source: "worker", Signal: "interaction_trap", Confidence: "medium"}},
		{"same intent", &db.TaskTargetHoneypot{AssetID: 91, Port: &port, Scheme: "https", IntentID: &sameIntentID, Source: "detector", Signal: "deception_fingerprint", Confidence: "low", Status: db.TaskTargetHoneypotStatusSuspected}, valid},
		{"operator signal", baseline, db.TaskTargetHoneypotInput{AssetID: 91, Port: 443, Scheme: "https", Source: "operator", Signal: "interaction_trap", Confidence: "medium"}},
		{"two medium observations", &db.TaskTargetHoneypot{AssetID: 91, Port: &port, Scheme: "https", Source: "detector", Signal: "deception_fingerprint", Confidence: "medium", Status: db.TaskTargetHoneypotStatusSuspected}, valid},
		{"resolved assessment", &db.TaskTargetHoneypot{AssetID: 91, Port: &port, Scheme: "https", Source: "detector", Signal: "deception_fingerprint", Confidence: "low", Status: db.TaskTargetHoneypotStatusResolved}, valid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if corroboratesTargetHoneypotSignal(tt.previous, tt.current) {
				t.Fatal("unexpected automatic avoidance corroboration")
			}
		})
	}
}

func TestTargetHoneypotReportResultReflectsControlPlaneOutcome(t *testing.T) {
	result := targetHoneypotReportResult(&db.TaskTargetHoneypotIsolation{
		Risk:             &db.TaskTargetHoneypot{Status: db.TaskTargetHoneypotStatusAvoided},
		AvoidanceApplied: true,
	})
	if result.Status != db.TaskTargetHoneypotStatusAvoided || !result.AutomaticAvoidanceApplied {
		t.Fatalf("result=%+v", result)
	}
	if result := targetHoneypotReportResult(nil); result.Status != "" || result.AutomaticAvoidanceApplied {
		t.Fatalf("nil result=%+v", result)
	}
}

func TestTargetHoneypotTCPHTTPFallbackMustMatchAnchoredEndpoint(t *testing.T) {
	target := db.TaskTargetHoneypotProbeTarget{Host: "192.0.2.10", Port: 8088}
	valid := agent.TargetHoneypotTCPDetection{
		HTTPProbeAttempted: true,
		HTTPURL:            "http://192.0.2.10:8088/", HTTPMethod: "GET", HTTPStatus: 200,
		HTTPHeaders: map[string][]string{"Content-Type": {"text/html"}}, HTTPBody: []byte("fixture"),
	}
	if err := validateTargetHoneypotTCPHTTPExchange(valid, target); err != nil {
		t.Fatalf("valid same-endpoint exchange was rejected: %v", err)
	}
	anchoredTarget := target
	anchoredTarget.Scheme = "http"
	anchoredTarget.TargetURL = "http://192.0.2.10:8088/portal.html"
	anchoredPath := valid
	anchoredPath.HTTPURL = anchoredTarget.TargetURL
	if err := validateTargetHoneypotTCPHTTPExchange(anchoredPath, anchoredTarget); err != nil {
		t.Fatalf("valid exchange for the exact anchored path was rejected: %v", err)
	}
	for name, rawURL := range map[string]string{
		"different path":         "http://192.0.2.10:8088/admin",
		"path expansion":         "http://192.0.2.10:8088/portal.html/admin",
		"query on anchored path": "http://192.0.2.10:8088/portal.html?next=/admin",
	} {
		t.Run(name, func(t *testing.T) {
			detection := anchoredPath
			detection.HTTPURL = rawURL
			if err := validateTargetHoneypotTCPHTTPExchange(detection, anchoredTarget); err == nil {
				t.Fatalf("unexpectedly accepted unanchored HTTP endpoint %q", rawURL)
			}
		})
	}
	fixedSignal := valid
	fixedSignal.HTTPDetectionSignal = "interaction_trap"
	fixedSignal.HTTPDetectionConfidence = "high"
	if err := validateTargetHoneypotTCPHTTPExchange(fixedSignal, target); err != nil {
		t.Fatalf("fixed Runner signal with same-endpoint exchange was rejected: %v", err)
	}
	tlsEvidence := valid
	tlsEvidence.HTTPURL = "https://192.0.2.10:8088/"
	tlsEvidence.HTTPAllowInvalidTLSCert = true
	if err := validateTargetHoneypotTCPHTTPExchange(tlsEvidence, target); err != nil {
		t.Fatalf("valid same-endpoint HTTPS exchange was rejected: %v", err)
	}
	if err := validateTargetHoneypotTCPHTTPExchange(agent.TargetHoneypotTCPDetection{}, target); err != nil {
		t.Fatalf("TCP-only evidence should remain valid: %v", err)
	}
	for name, mutate := range map[string]func(*agent.TargetHoneypotTCPDetection){
		"different host":  func(detection *agent.TargetHoneypotTCPDetection) { detection.HTTPURL = "http://192.0.2.11:8088/" },
		"different port":  func(detection *agent.TargetHoneypotTCPDetection) { detection.HTTPURL = "http://192.0.2.10:8089/" },
		"path expansion":  func(detection *agent.TargetHoneypotTCPDetection) { detection.HTTPURL = "http://192.0.2.10:8088/admin" },
		"query expansion": func(detection *agent.TargetHoneypotTCPDetection) { detection.HTTPURL = "http://192.0.2.10:8088/?x=1" },
		"non GET request": func(detection *agent.TargetHoneypotTCPDetection) { detection.HTTPMethod = "POST" },
		"partial context": func(detection *agent.TargetHoneypotTCPDetection) { detection.HTTPURL = "" },
		"unbound TLS certificate policy": func(detection *agent.TargetHoneypotTCPDetection) {
			detection.HTTPProbeAttempted = false
			detection.HTTPAllowInvalidTLSCert = true
		},
		"TLS policy on plaintext HTTP": func(detection *agent.TargetHoneypotTCPDetection) {
			detection.HTTPAllowInvalidTLSCert = true
		},
		"fixed signal without exchange": func(detection *agent.TargetHoneypotTCPDetection) {
			detection.HTTPURL = ""
			detection.HTTPMethod = ""
			detection.HTTPStatus = 0
			detection.HTTPHeaders = nil
			detection.HTTPBody = nil
			detection.HTTPDetectionSignal = "interaction_trap"
			detection.HTTPDetectionConfidence = "high"
		},
	} {
		t.Run(name, func(t *testing.T) {
			detection := valid
			mutate(&detection)
			if err := validateTargetHoneypotTCPHTTPExchange(detection, target); err == nil {
				t.Fatal("mismatched or incomplete HTTP evidence was accepted")
			}
		})
	}
}

func TestTargetHoneypotReporterKeepsClueSuspectedUntilParentReview(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	defer m.Close()

	task, err := m.CreateTask("蜜罐关联规避", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	taskID, err := parseTaskID(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET anti_honeypot_enabled=true WHERE id=$1`, taskID); err != nil {
		t.Fatal(err)
	}
	task.AntiHoneypotEnabled = true
	assetID, err := m.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL: "https://127.0.0.1:9445", TaskID: taskID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM assets WHERE id=$1`, assetID) })
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "synthetic"}, 1, []int64{assetID}, "test")
	if err != nil {
		t.Fatal(err)
	}
	secondIntentID, err := task.Store.AddIntent(map[string]any{"summary": "independent behavior check"}, 1, []int64{assetID}, "test")
	if err != nil {
		t.Fatal(err)
	}

	server := &Server{m: m}
	detector := server.targetHoneypotSignalReporterWithSource(task, "detector", true)
	worker := server.targetHoneypotSignalReporter(task)
	if detector == nil || worker == nil {
		t.Fatal("expected target honeypot reporters")
	}
	first, err := detector(agent.TargetHoneypotSignal{
		TaskID: taskID, IntentID: intentID, AssetID: assetID, Port: 9445, Scheme: "https",
		Signal: "deception_fingerprint", Confidence: "low",
	})
	if err != nil {
		t.Fatal(err)
	}
	if first.Status != db.TaskTargetHoneypotStatusSuspected || first.AutomaticAvoidanceApplied {
		t.Fatalf("single detector result=%+v", first)
	}
	risks, err := m.pg.ListTaskTargetHoneypots(taskID)
	if err != nil || len(risks) != 1 || risks[0].Status != db.TaskTargetHoneypotStatusSuspected ||
		risks[0].Source != "detector" || risks[0].Confidence != "low" {
		t.Fatalf("single detector signal risks=%+v err=%v", risks, err)
	}
	second, err := worker(agent.TargetHoneypotSignal{
		TaskID: taskID, IntentID: secondIntentID, AssetID: assetID, Port: 9445, Scheme: "https",
		Signal: "interaction_trap", Confidence: "medium",
	})
	if err != nil {
		t.Fatal(err)
	}
	if second.Status != db.TaskTargetHoneypotStatusSuspected || second.AutomaticAvoidanceApplied {
		t.Fatalf("corroborating clue must remain suspected until parent review: %+v", second)
	}
	risks, err = m.pg.ListTaskTargetHoneypots(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(risks) != 1 || risks[0].Status != db.TaskTargetHoneypotStatusSuspected || risks[0].Verified || risks[0].BlockRuleID != nil {
		t.Fatalf("corroborating clues changed status before parent review: %+v", risks)
	}
}

func TestTargetHoneypotRunnerObservationDoesNotDowngradeReportedSignal(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	defer m.Close()
	previousAntiHoneypotEnabled := m.AntiHoneypotEnabled()
	if err := m.PG().SetBool(settingAntiHoneypotEnabled, true); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := m.PG().SetBool(settingAntiHoneypotEnabled, previousAntiHoneypotEnabled); err != nil {
			t.Errorf("恢复系统蜜罐策略失败: %v", err)
		}
	}()
	antiHoneypotEnabled := true
	task, err := m.CreateTaskWithOptions("蜜罐信号保留", "验证普通 Runner 观察不覆盖已有强线索", db.TaskCreateOptions{
		AntiHoneypotEnabledOverride: &antiHoneypotEnabled,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := m.DeleteTask(task.ID, DeleteTaskOptions{DeleteAssets: true}); err != nil {
			t.Errorf("删除测试任务失败: %v", err)
		}
	}()
	taskID, err := parseTaskID(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	assetID, err := m.Assets().UpsertIP(db.UpsertIPReq{
		IP: "192.0.2.211", OpenPorts: []db.PortService{{Port: 9209, Service: "http"}}, TaskID: taskID,
	})
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "观察已授权服务"}, 5, []int64{assetID}, "test")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{m: m}
	strongReport, err := s.targetHoneypotSignalReporter(task)(agent.TargetHoneypotSignal{
		TaskID: taskID, IntentID: intentID, AssetID: assetID, Port: 9209, Scheme: "http",
		Signal: "interaction_trap", Confidence: "medium",
	})
	if err != nil || strongReport.RiskID <= 0 {
		t.Fatalf("记录行为线索=%+v err=%v", strongReport, err)
	}
	observation, err := s.recordTargetHoneypotSignal(task, taskID, "detector", true, agent.TargetHoneypotSignal{
		TaskID: taskID, IntentID: intentID, AssetID: assetID, Port: 9209, Scheme: "http",
		Signal: "service_observation", Confidence: "low",
	}, &targetHoneypotAssessmentEvidence{TargetURL: "http://192.0.2.211:9209/"})
	if err != nil || observation.RiskID != strongReport.RiskID {
		t.Fatalf("登记 Runner 普通观察=%+v err=%v", observation, err)
	}
	risks, err := m.PG().ListTaskTargetHoneypots(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(risks) != 1 || risks[0].ID != strongReport.RiskID || risks[0].Signal != "interaction_trap" ||
		risks[0].Confidence != "medium" || risks[0].Source != "worker" || risks[0].IntentID == nil || *risks[0].IntentID != intentID {
		t.Fatalf("普通 Runner 观察覆盖了已有线索: %+v", risks)
	}
}

func TestTargetHoneypotReviewRequiresFactFromCompletedChild(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	defer m.Close()

	task, err := m.CreateTask("蜜罐子任务交接", "核验事实必须先交回主 Agent", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	taskID, err := parseTaskID(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET anti_honeypot_enabled=true WHERE id=$1`, taskID); err != nil {
		t.Fatal(err)
	}
	task.AntiHoneypotEnabled = true
	assetID, err := m.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://127.0.0.1:9449", TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	risk, err := m.pg.RecordTaskTargetHoneypot(db.TaskTargetHoneypotInput{
		TaskID: taskID, AssetID: assetID, Port: 9449, Scheme: "https",
		Source: "worker", Signal: "inconsistent_service", Confidence: "low",
	})
	if err != nil {
		t.Fatal(err)
	}
	childID, err := task.Store.AddIntent(map[string]any{
		"summary":                 "只读核验疑似蜜罐线索",
		"target_honeypot_risk_id": risk.ID,
		"asset_ids":               []int64{assetID},
	}, 9, []int64{assetID}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetIntentState(childID, "done"); err != nil {
		t.Fatal(err)
	}

	server := &Server{m: m}
	reporter := server.targetHoneypotReviewReporter(task)
	if reporter == nil {
		t.Fatal("主 Agent 蜜罐裁定 reporter 不可用")
	}
	review := agent.TargetHoneypotReview{RiskID: risk.ID, VerificationIntentID: childID, Verdict: "confirmed"}
	if _, err := reporter(review); err == nil {
		t.Fatal("没有子 Agent 事实时主 Agent 不应更新线索状态")
	}
	unchanged, err := m.pg.TaskTargetHoneypotByID(taskID, risk.ID)
	if err != nil || unchanged.Status != db.TaskTargetHoneypotStatusSuspected {
		t.Fatalf("无核验事实时线索状态变化: risk=%+v err=%v", unchanged, err)
	}

	factID, err := task.Store.AddNode(db.KindFact, map[string]any{
		"summary":  "精确端点预检观察支持蜜罐判断",
		"evidence": "只读预检返回与服务声明矛盾的协议响应",
	}, 5, "confirmed", "worker", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.Link(childID, db.RelYields, factID); err != nil {
		t.Fatal(err)
	}
	result, err := reporter(review)
	if err != nil {
		t.Fatalf("子 Agent 提交事实后主 Agent 裁定失败: %v", err)
	}
	updated, err := m.pg.TaskTargetHoneypotByID(taskID, risk.ID)
	if err != nil || result.Status != db.TaskTargetHoneypotStatusAvoided || updated.Status != db.TaskTargetHoneypotStatusAvoided || !updated.Verified {
		t.Fatalf("主 Agent 裁定后状态未更新: result=%+v risk=%+v err=%v", result, updated, err)
	}
}

func TestPlannerHoneypotSignalRequiresCompletedAnchoredIntent(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	defer m.Close()

	task, err := m.CreateTask("Planner 蜜罐线索交接", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	taskID, err := parseTaskID(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET anti_honeypot_enabled=true WHERE id=$1`, taskID); err != nil {
		t.Fatal(err)
	}
	task.AntiHoneypotEnabled = true
	assetID, err := m.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL: "https://127.0.0.1:9448", TaskID: taskID,
	})
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "completed service observation"}, 1, []int64{assetID}, "test")
	if err != nil {
		t.Fatal(err)
	}
	factID, err := task.Store.AddNode(db.KindFact, map[string]any{
		"summary":    "页面和服务声明不一致",
		"detail":     "声明为完整设备登录服务的端点在多条已授权路径上返回统一 Go 风格 404。",
		"evidence":   "GET /fixture-path -> 404",
		"confidence": "observed",
	}, 5, "confirmed", "worker", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.Link(intentID, db.RelYields, factID); err != nil {
		t.Fatal(err)
	}
	server := &Server{m: m}
	defer server.Close()
	reporter := server.targetHoneypotSignalReporterWithSource(task, "planner", false)
	signal := agent.TargetHoneypotSignal{
		TaskID: taskID, IntentID: intentID, AssetID: assetID, Port: 9448, Scheme: "https",
		Signal: "inconsistent_service", Confidence: "high",
		AnalysisSummary: "最强蜜罐解释：声明为设备登录服务的路径持续返回不匹配响应。最强正常解释：可能只开放认证路由，需直接核验。",
	}
	if _, err := reporter(signal); err == nil {
		t.Fatal("Planner must not cite an intent before its Worker has completed")
	}
	if err := task.Store.SetIntentState(intentID, "done"); err != nil {
		t.Fatal(err)
	}
	pendingIntentID, err := task.Store.AddIntent(map[string]any{"summary": "unfinished service observation"}, 1, []int64{assetID}, "test")
	if err != nil {
		t.Fatal(err)
	}
	pendingFactID, err := task.Store.AddNode(db.KindFact, map[string]any{
		"summary": "尚未完成的观察",
	}, 5, "confirmed", "worker", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.Link(pendingIntentID, db.RelYields, pendingFactID); err != nil {
		t.Fatal(err)
	}
	result, err := reporter(signal)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != db.TaskTargetHoneypotStatusSuspected || result.RiskID <= 0 || result.AutomaticAvoidanceApplied {
		t.Fatalf("Planner signal must create a reviewable clue without direct isolation: %+v", result)
	}
	risks, err := m.pg.ListTaskTargetHoneypots(taskID)
	if err != nil || len(risks) != 1 || risks[0].Source != "planner" || risks[0].Confidence != "medium" ||
		risks[0].IntentID == nil || *risks[0].IntentID != intentID {
		t.Fatalf("Planner signal was not stored with its bounded provenance: risks=%+v err=%v", risks, err)
	}
	var assessmentCount int
	if err := m.pg.QueryRow(`SELECT count(*) FROM task_target_honeypot_llm_assessments WHERE task_id=$1 AND risk_id=$2`, taskID, result.RiskID).Scan(&assessmentCount); err != nil {
		t.Fatalf("检查是否启动独立 LLM 研判失败: %v", err)
	}
	if assessmentCount != 0 {
		t.Fatalf("线索上报启动了独立 LLM 研判 %d 次", assessmentCount)
	}
	_ = pendingFactID
}

func TestTargetHoneypotReporterAvoidsConcurrentCorroboratedEndpoint(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	defer m.Close()

	task, err := m.CreateTask("蜜罐并发规避", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	taskID, err := parseTaskID(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET anti_honeypot_enabled=true WHERE id=$1`, taskID); err != nil {
		t.Fatal(err)
	}
	task.AntiHoneypotEnabled = true
	assetID, err := m.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL: "https://127.0.0.1:9447", TaskID: taskID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM assets WHERE id=$1`, assetID) })
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "synthetic"}, 1, []int64{assetID}, "test")
	if err != nil {
		t.Fatal(err)
	}
	secondIntentID, err := task.Store.AddIntent(map[string]any{"summary": "independent behavior check"}, 1, []int64{assetID}, "test")
	if err != nil {
		t.Fatal(err)
	}

	server := &Server{m: m}
	detector := server.targetHoneypotSignalReporterWithSource(task, "detector", true)
	worker := server.targetHoneypotSignalReporter(task)
	start := make(chan struct{})
	errs := make(chan error, 2)
	var workers sync.WaitGroup
	for _, report := range []struct {
		reporter   agent.TargetHoneypotReporter
		intentID   int64
		signal     string
		confidence string
	}{
		{reporter: detector, intentID: intentID, signal: "deception_fingerprint", confidence: "low"},
		{reporter: worker, intentID: secondIntentID, signal: "interaction_trap", confidence: "medium"},
	} {
		workers.Add(1)
		go func(report struct {
			reporter   agent.TargetHoneypotReporter
			intentID   int64
			signal     string
			confidence string
		}) {
			defer workers.Done()
			<-start
			_, err := report.reporter(agent.TargetHoneypotSignal{
				TaskID: taskID, IntentID: report.intentID, AssetID: assetID, Port: 9447, Scheme: "https",
				Signal: report.signal, Confidence: report.confidence,
			})
			errs <- err
		}(report)
	}
	close(start)
	workers.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}

	risks, err := m.pg.ListTaskTargetHoneypots(taskID)
	if err != nil || len(risks) != 1 || risks[0].Status != db.TaskTargetHoneypotStatusSuspected || risks[0].BlockRuleID != nil {
		t.Fatalf("concurrent clues must remain suspected until parent review: risks=%+v err=%v", risks, err)
	}
}
