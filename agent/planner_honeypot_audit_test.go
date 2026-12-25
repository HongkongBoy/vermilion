package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/wpsec/ARTEX-local/db"
)

const serviceAuditBatchSize = 64

func TestEnsureTargetHoneypotDirectVerificationWaitsForSavedAssessment(t *testing.T) {
	pg := testDB(t)
	t.Cleanup(func() {
		if err := pg.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	task, err := pg.CreateTaskWithOptions("等待蜜罐评估证据", "只在评估证据保存后派发离线核验", db.TaskCreateOptions{AntiHoneypotEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := pg.DeleteTask(task.ID); err != nil {
			t.Errorf("delete test task: %v", err)
		}
	})
	host := fmt.Sprintf("honeypot-evidence-%d.invalid", task.ID)
	assetID, err := pg.Assets().UpsertRootDomain(db.UpsertRootDomainReq{Domain: host, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := pg.Assets().DeleteByIDs([]int64{assetID}); err != nil {
			t.Errorf("delete test asset: %v", err)
		}
	})
	risk, err := pg.RecordTaskTargetHoneypot(db.TaskTargetHoneypotInput{
		TaskID: task.ID, AssetID: assetID, Port: 18080, Scheme: "http",
		Source: "operator", Signal: "inconsistent_service", Confidence: "medium",
	})
	if err != nil {
		t.Fatal(err)
	}
	exploration := pg.Exploration(task.ExplorationID)
	available, err := pg.Assets().TargetHoneypotVerificationEvidenceAvailable(task.ID, risk.ID)
	if err != nil || available {
		t.Fatalf("assessment evidence available before assessment=%v err=%v; want false", available, err)
	}
	if id, created, err := ensureTargetHoneypotDirectVerificationIntent(task.ID, pg.Assets(), exploration); err != nil || created || id != 0 {
		t.Fatalf("verification before assessment=(%d, %v), err=%v; want no intent", id, created, err)
	}
	intents, err := exploration.ListByKind(db.KindIntent, 20)
	if err != nil || len(intents) != 0 {
		t.Fatalf("intents before assessment=%d err=%v; want none", len(intents), err)
	}
	_, created, err := pg.CreateTaskTargetHoneypotLLMAssessment(db.TaskTargetHoneypotLLMAssessmentInput{
		RiskID: risk.ID, TaskID: task.ID, SummaryHash: strings.Repeat("a", 64),
		RuleVersion: "target-honeypot-rules-fixture", PromptVersion: "target-honeypot-assessment-fixture",
		AssessmentInput: []byte(`{"http_exchange_available":true}`),
	})
	if err != nil || !created {
		t.Fatalf("save assessment evidence: created=%v err=%v", created, err)
	}
	available, err = pg.Assets().TargetHoneypotVerificationEvidenceAvailable(task.ID, risk.ID)
	if err != nil || !available {
		t.Fatalf("assessment evidence available after assessment=%v err=%v; want true", available, err)
	}
	id, created, err := ensureTargetHoneypotDirectVerificationIntent(task.ID, pg.Assets(), exploration)
	if err != nil || !created || id <= 0 {
		t.Fatalf("verification after assessment=(%d, %v), err=%v", id, created, err)
	}
	intent, err := exploration.GetNode(id)
	if err != nil || intent == nil {
		t.Fatalf("verification intent is not bound to risk %d: intent=%+v err=%v", risk.ID, intent, err)
	}
	var payload struct {
		RiskID int64 `json:"target_honeypot_risk_id"`
	}
	if err := json.Unmarshal(intent.Payload, &payload); err != nil || payload.RiskID != risk.ID {
		t.Fatalf("verification intent risk id=%d, want %d (decode err=%v)", payload.RiskID, risk.ID, err)
	}
}

func TestEnsureTargetHoneypotServiceAuditIntentProbesTaskInventory(t *testing.T) {
	pg := testDB(t)
	t.Cleanup(func() {
		if err := pg.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	task, err := pg.CreateTaskWithOptions("蜜罐服务审计测试", "覆盖任务授权服务清单", db.TaskCreateOptions{AntiHoneypotEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := pg.DeleteTask(task.ID); err != nil {
			t.Errorf("delete test task: %v", err)
		}
	})

	assets := pg.Assets()
	openPorts := []db.PortService{{Port: 22, Service: "ssh"}}
	for i := 0; i < 18; i++ {
		port := 30000 + i
		service := "tcp"
		if i == 0 {
			port = 8080
			service = "http"
		}
		openPorts = append(openPorts, db.PortService{Port: port, Service: service})
	}
	ipID, err := assets.UpsertIP(db.UpsertIPReq{IP: "192.0.2.211", OpenPorts: openPorts, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	serviceID, err := assets.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "http://192.0.2.211:8080", IP: "192.0.2.211", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	endpointID, err := assets.UpsertEndpoint(db.UpsertEndpointReq{URL: "http://192.0.2.211:8080/login", Method: "GET", IP: "192.0.2.211", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}

	exploration := pg.Exploration(task.ExplorationID)
	priorAnalysisID, err := exploration.AddIntent(map[string]any{
		"summary": "历史 Worker 已分析 192.0.2.211:8080 疑似仿冒服务",
	}, 5, []int64{ipID, serviceID, endpointID}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := exploration.CompareAndSetIntentState(priorAnalysisID, "open", "done"); err != nil || !changed {
		t.Fatalf("complete prior ordinary analysis: changed=%v err=%v", changed, err)
	}
	priorCandidates, err := exploration.ListSuspectedTargetHoneypots(100)
	if err != nil || len(priorCandidates) != 0 {
		t.Fatalf("ordinary analysis text must not masquerade as a structured honeypot clue: candidates=%+v err=%v", priorCandidates, err)
	}

	intentID, pending, err := ensureTargetHoneypotServiceAuditIntent(task.ID, assets, exploration)
	if err != nil || !pending || intentID <= 0 {
		t.Fatalf("ensure service audit intent=(%d, %v), err=%v", intentID, pending, err)
	}
	intent, err := exploration.GetNode(intentID)
	if err != nil || intent == nil {
		t.Fatalf("load generated audit intent: intent=%v err=%v", intent, err)
	}
	var payload struct {
		Audit    bool    `json:"target_honeypot_service_audit"`
		AssetIDs []int64 `json:"asset_ids"`
	}
	if err := json.Unmarshal(intent.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	anchored := make(map[int64]struct{}, len(payload.AssetIDs))
	for _, id := range payload.AssetIDs {
		anchored[id] = struct{}{}
	}
	if !payload.Audit || len(payload.AssetIDs) != 3 {
		t.Fatalf("generated intent payload does not anchor the IP, service and endpoint: %+v", payload)
	}
	for _, id := range []int64{ipID, serviceID, endpointID} {
		if _, ok := anchored[id]; !ok {
			t.Fatalf("generated intent did not include task asset %d: %+v", id, payload.AssetIDs)
		}
	}

	if _, err := assets.EnsureTaskTargetHoneypotProbeCandidates(task.ID, intentID); err != nil {
		t.Fatalf("create candidates from generated intent: %v", err)
	}
	auditTargets, err := assets.ListTaskTargetHoneypotProbeTargets(task.ID, intentID, 64)
	if err != nil {
		t.Fatal(err)
	}
	probedPaths := make(map[string]bool)
	serviceTargetCount := 0
	var expectedRegisteredPaths []string
	for _, target := range auditTargets {
		if target.Host == "192.0.2.211" && target.Port == 8080 {
			serviceTargetCount++
			probedPaths[target.TargetURL] = true
			for _, path := range target.RegisteredPaths {
				probedPaths[path] = true
				expectedRegisteredPaths = append(expectedRegisteredPaths, path)
			}
		}
	}
	if serviceTargetCount != 1 || !probedPaths["http://192.0.2.211:8080/"] && !probedPaths["/"] || !probedPaths["http://192.0.2.211:8080/login"] && !probedPaths["/login"] {
		t.Fatalf("service audit did not preserve one endpoint and both registered paths: targets=%d paths=%v", serviceTargetCount, probedPaths)
	}
	tools := NewToolSet(exploration, "worker")
	tools.as = assets
	tools.SetTaskID(task.ID)
	tools.SetOwnerNode(intentID)
	var probed atomic.Int32
	probedURLs := make(chan string, 64)
	probedRegisteredPaths := make(chan string, 64)
	tools.SetTargetHoneypotServiceProbe(func(_ context.Context, target db.TaskTargetHoneypotProbeTarget) (map[string]any, error) {
		probed.Add(1)
		if target.Port == 8080 {
			probedURLs <- target.TargetURL
		}
		return map[string]any{"risk_id": target.RiskID, "port": target.Port, "observation_status": "observed"}, nil
	})
	tools.setTargetHoneypotServicePathProbe(func(_ context.Context, _ db.TaskTargetHoneypotProbeTarget, path string) (map[string]any, error) {
		probedRegisteredPaths <- path
		return map[string]any{"observation_status": "observed"}, nil
	})
	completed, failed, err := tools.preflightTargetHoneypotServices(context.Background())
	if err != nil || failed != 0 || completed != len(auditTargets) || int(probed.Load()) != completed {
		t.Fatalf("preflight=(%d complete, %d failed, %d probed), err=%v; want one candidate per authorized service", completed, failed, probed.Load(), err)
	}
	probedPaths = make(map[string]bool)
	for len(probedURLs) > 0 {
		probedPaths[<-probedURLs] = true
	}
	registeredPaths := make(map[string]bool)
	for len(probedRegisteredPaths) > 0 {
		registeredPaths[<-probedRegisteredPaths] = true
	}
	for _, path := range expectedRegisteredPaths {
		if !registeredPaths[path] {
			t.Fatalf("Runner preflight omitted a registered 8080 path: base=%v supplemental=%v", probedPaths, registeredPaths)
		}
	}

	if nextID, pending, err := ensureTargetHoneypotServiceAuditIntent(task.ID, assets, exploration); err != nil || !pending || nextID != intentID {
		t.Fatalf("pending audit intent=(%d, %v), err=%v; want same active intent", nextID, pending, err)
	}
	if changed, err := exploration.CompareAndSetIntentState(intentID, "open", "done"); err != nil || !changed {
		t.Fatalf("complete service audit intent: changed=%v err=%v", changed, err)
	}

	candidates, err := exploration.ListSuspectedTargetHoneypots(100)
	if err != nil || len(candidates) == 0 {
		t.Fatalf("load unassessed service candidates: %d candidates err=%v", len(candidates), err)
	}
	var candidate db.TaskTargetHoneypotPlannerCandidate
	for _, item := range candidates {
		if item.NeedsDirectProbe && item.VerificationAttempts == 0 && item.VerificationIntentID == nil {
			candidate = item
			break
		}
	}
	if candidate.RiskID == 0 {
		t.Fatal("audit did not expose an unassessed service candidate for direct verification")
	}
	if _, err := pg.Exec(`UPDATE task_target_honeypots
		SET probe_status='failed', probe_attempts=1, probe_error_class=$2
		WHERE task_id=$1 AND id=$3`, task.ID, db.TaskTargetHoneypotProbeErrorRunnerError, candidate.RiskID); err != nil {
		t.Fatalf("mark one service probe retryable: %v", err)
	}
	deniedPortScope, err := json.Marshal(db.TaskPortScope{
		State: "restricted", Allow: []string{}, Deny: []string{fmt.Sprintf("%d", candidate.Port)},
	})
	if err != nil {
		t.Fatalf("encode excluded retry port scope: %v", err)
	}
	if _, err := pg.Exec(`UPDATE tasks SET port_scope=$2::jsonb WHERE id=$1`, task.ID, string(deniedPortScope)); err != nil {
		t.Fatalf("exclude failed service port: %v", err)
	}
	if blockedAuditID, pending, err := ensureTargetHoneypotServiceAuditIntent(task.ID, assets, exploration); err != nil || pending || blockedAuditID != 0 {
		t.Fatalf("excluded failed service audit=(%d, %v), err=%v; excluded ports must not trigger retries", blockedAuditID, pending, err)
	}
	unrestrictedPortScope, err := json.Marshal(db.TaskPortScope{
		State: "none", Allow: []string{}, Deny: []string{},
	})
	if err != nil {
		t.Fatalf("encode unrestricted fixture port scope: %v", err)
	}
	if _, err := pg.Exec(`UPDATE tasks SET port_scope=$2::jsonb WHERE id=$1`, task.ID, string(unrestrictedPortScope)); err != nil {
		t.Fatalf("restore unrestricted fixture port scope: %v", err)
	}
	retryAuditID, pending, err := ensureTargetHoneypotServiceAuditIntent(task.ID, assets, exploration)
	if err != nil || !pending || retryAuditID <= intentID {
		t.Fatalf("retry audit=(%d, %v), err=%v; want a new audit for the failed service", retryAuditID, pending, err)
	}
	if _, err := assets.EnsureTaskTargetHoneypotProbeCandidates(task.ID, retryAuditID); err != nil {
		t.Fatalf("reuse failed service candidate in retry audit: %v", err)
	}
	attempt, err := assets.ClaimTaskTargetHoneypotProbe(task.ID, retryAuditID, candidate.RiskID)
	if err != nil || attempt != 2 {
		t.Fatalf("claim retry attempt=(%d, %v), want attempt 2", attempt, err)
	}
	if err := assets.FinishTaskTargetHoneypotProbe(task.ID, retryAuditID, candidate.RiskID, attempt, "observed", ""); err != nil {
		t.Fatalf("complete retried service probe: %v", err)
	}
	if changed, err := exploration.CompareAndSetIntentState(retryAuditID, "open", "done"); err != nil || !changed {
		t.Fatalf("complete retry audit: changed=%v err=%v", changed, err)
	}
	if _, err := pg.Exec(`UPDATE task_target_honeypots
		SET probe_status='failed', probe_attempts=$2, probe_error_class=$3
		WHERE task_id=$1 AND id=$4`, task.ID, db.MaxTaskTargetHoneypotProbeAttempts, db.TaskTargetHoneypotProbeErrorRunnerError, candidate.RiskID); err != nil {
		t.Fatalf("mark service probe retry budget exhausted: %v", err)
	}
	if exhaustedID, pending, err := ensureTargetHoneypotServiceAuditIntent(task.ID, assets, exploration); err != nil || pending || exhaustedID != 0 {
		t.Fatalf("exhausted probe audit=(%d, %v), err=%v; do not schedule beyond the attempt limit", exhaustedID, pending, err)
	}
	newIP := fmt.Sprintf("192.0.2.%d", 212+task.ID%40)
	if _, err := assets.UpsertIP(db.UpsertIPReq{IP: newIP, OpenPorts: []db.PortService{{Port: 45555, Service: "tcp"}}, TaskID: task.ID}); err != nil {
		t.Fatal(err)
	}
	if nextID, pending, err := ensureTargetHoneypotServiceAuditIntent(task.ID, assets, exploration); err != nil || !pending || nextID <= retryAuditID {
		t.Fatalf("newly discovered service audit=(%d, %v), err=%v", nextID, pending, err)
	}

}

func TestEnsureTargetHoneypotServiceAuditIntentContinuesAfterBatchLimit(t *testing.T) {
	pg := testDB(t)
	t.Cleanup(func() {
		if err := pg.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	task, err := pg.CreateTaskWithOptions("蜜罐服务审计分批测试", "确保大清单逐批核验", db.TaskCreateOptions{AntiHoneypotEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	var testAssetIDs []int64
	t.Cleanup(func() {
		if err := pg.DeleteTask(task.ID); err != nil {
			t.Errorf("delete test task: %v", err)
		}
		if _, err := pg.Assets().DeleteByIDs(testAssetIDs); err != nil {
			t.Errorf("delete test assets: %v", err)
		}
	})

	assets := pg.Assets()
	for i := 1; i <= serviceAuditBatchSize+1; i++ {
		ip := fmt.Sprintf("2001:db8::%x", task.ID*100+int64(i))
		assetID, err := assets.UpsertIP(db.UpsertIPReq{
			IP: ip, OpenPorts: []db.PortService{{Port: 30000 + i, Service: "tcp"}}, TaskID: task.ID,
		})
		if err != nil {
			t.Fatalf("insert task service asset %s: %v", ip, err)
		}
		testAssetIDs = append(testAssetIDs, assetID)
	}

	exploration := pg.Exploration(task.ExplorationID)
	firstID, pending, err := ensureTargetHoneypotServiceAuditIntent(task.ID, assets, exploration)
	if err != nil || !pending || firstID <= 0 {
		t.Fatalf("first audit intent=(%d, %v), err=%v", firstID, pending, err)
	}
	first, err := exploration.GetNode(firstID)
	if err != nil || first == nil {
		t.Fatalf("load first audit intent: intent=%v err=%v", first, err)
	}
	var firstPayload struct {
		AssetIDs []int64 `json:"asset_ids"`
	}
	if err := json.Unmarshal(first.Payload, &firstPayload); err != nil {
		t.Fatal(err)
	}
	if len(firstPayload.AssetIDs) != serviceAuditBatchSize {
		t.Fatalf("first batch has %d assets; want %d", len(firstPayload.AssetIDs), serviceAuditBatchSize)
	}
	if changed, err := exploration.CompareAndSetIntentState(firstID, "open", "done"); err != nil || !changed {
		t.Fatalf("complete first audit intent: changed=%v err=%v", changed, err)
	}

	secondID, pending, err := ensureTargetHoneypotServiceAuditIntent(task.ID, assets, exploration)
	if err != nil || !pending || secondID <= firstID {
		t.Fatalf("second audit intent=(%d, %v), err=%v", secondID, pending, err)
	}
	second, err := exploration.GetNode(secondID)
	if err != nil || second == nil {
		t.Fatalf("load second audit intent: intent=%v err=%v", second, err)
	}
	var secondPayload struct {
		AssetIDs []int64 `json:"asset_ids"`
	}
	if err := json.Unmarshal(second.Payload, &secondPayload); err != nil {
		t.Fatal(err)
	}
	if len(secondPayload.AssetIDs) != 1 {
		t.Fatalf("second batch does not contain the remaining service asset: %+v", secondPayload.AssetIDs)
	}
	for _, id := range firstPayload.AssetIDs {
		if id == secondPayload.AssetIDs[0] {
			t.Fatalf("second batch repeated asset %d from the completed first batch", id)
		}
	}
	if changed, err := exploration.CompareAndSetIntentState(secondID, "open", "done"); err != nil || !changed {
		t.Fatalf("complete second audit intent: changed=%v err=%v", changed, err)
	}
	if id, pending, err := ensureTargetHoneypotServiceAuditIntent(task.ID, assets, exploration); err != nil || pending || id != 0 {
		t.Fatalf("completed inventory audit=(%d, %v), err=%v; want no pending audit", id, pending, err)
	}

	previouslyAuditedAssets, err := assets.GetByIDs(firstPayload.AssetIDs)
	if err != nil {
		t.Fatalf("load previously audited assets: %v", err)
	}
	var changedAssetID int64
	var changedIP string
	for _, asset := range previouslyAuditedAssets {
		if asset != nil && asset.Type == "ip" && len(asset.OpenPorts) > 0 {
			changedAssetID, changedIP = asset.ID, asset.IP
			break
		}
	}
	if changedAssetID == 0 || changedIP == "" {
		t.Fatal("first service audit batch has no IP asset to update")
	}
	usedPorts := make(map[string]struct{})
	for _, openPort := range previouslyAuditedAssets {
		if openPort == nil || openPort.ID != changedAssetID {
			continue
		}
		for _, service := range openPort.OpenPorts {
			usedPorts[fmt.Sprint(service["port"])] = struct{}{}
		}
	}
	addedPort := 41001
	for ; addedPort <= 65535; addedPort++ {
		if _, exists := usedPorts[fmt.Sprint(addedPort)]; !exists {
			break
		}
	}
	if addedPort > 65535 {
		t.Fatal("no unused TCP port available for inventory mutation")
	}
	addedPortAssetID, err := assets.UpsertIP(db.UpsertIPReq{
		IP: changedIP, OpenPorts: []db.PortService{{Port: addedPort, Service: "http"}}, TaskID: task.ID,
	})
	if err != nil {
		t.Fatalf("add service to previously audited IP asset: %v", err)
	}
	changedAuditID, pending, err := ensureTargetHoneypotServiceAuditIntent(task.ID, assets, exploration)
	if err != nil || !pending || changedAuditID <= secondID {
		t.Fatalf("changed service inventory audit=(%d, %v), err=%v", changedAuditID, pending, err)
	}
	changedAudit, err := exploration.GetNode(changedAuditID)
	if err != nil || changedAudit == nil {
		t.Fatalf("load changed inventory audit: intent=%v err=%v", changedAudit, err)
	}
	var changedPayload struct {
		AssetIDs        []int64           `json:"asset_ids"`
		InventoryHashes map[string]string `json:"target_honeypot_service_inventory_hashes"`
	}
	if err := json.Unmarshal(changedAudit.Payload, &changedPayload); err != nil {
		t.Fatal(err)
	}
	if len(changedPayload.AssetIDs) != 1 || changedPayload.AssetIDs[0] != changedAssetID || addedPortAssetID != changedAssetID || changedPayload.InventoryHashes[fmt.Sprint(changedAssetID)] == "" {
		t.Fatalf("changed inventory audit did not isolate the updated asset and fingerprint: %+v", changedPayload)
	}
	if changed, err := exploration.CompareAndSetIntentState(changedAuditID, "open", "done"); err != nil || !changed {
		t.Fatalf("complete changed inventory audit: changed=%v err=%v", changed, err)
	}
	if id, pending, err := ensureTargetHoneypotServiceAuditIntent(task.ID, assets, exploration); err != nil || pending || id != 0 {
		t.Fatalf("unchanged inventory after re-audit=(%d, %v), err=%v; want no pending audit", id, pending, err)
	}
}
