package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/wpsec/ARTEX-local/db"
)

func TestReportFindingAdvertisesEndpointProvenanceForHoneypotTasks(t *testing.T) {
	tools := NewToolSet(nil, "worker")
	tools.SetRequireFindingEndpoint(true)

	schema := tools.addFinding().InputSchema()
	properties, ok := schema["properties"].(map[string]any)
	if !ok {
		t.Fatal("report_finding schema lacks properties")
	}
	if _, ok := properties["target_endpoint"]; !ok {
		t.Fatal("honeypot-enabled report_finding must expose target_endpoint")
	}
}

func TestReportFindingRejectsAvoidedTargetEndpoint(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("蜜罐端点报告门禁", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	assetID, err := d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL:    "https://finding-honeypot-gate.example.test:8443",
		TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, assetID) })
	if _, err := d.RecordAndAvoidTaskTargetHoneypot(db.TaskTargetHoneypotInput{
		TaskID: task.ID, AssetID: assetID, Port: 8443, Scheme: "https",
		Source: "detector", Signal: "interaction_trap", Confidence: "high",
	}); err != nil {
		t.Fatal(err)
	}

	tools := NewToolSet(d.Exploration(task.ExplorationID), "fixture")
	tools.SetTaskID(task.ID)
	tools.SetRequireFindingEndpoint(true)
	missingEndpoint, _ := json.Marshal(map[string]any{
		"vulnclass": "fixture", "severity": "high", "summary": "missing endpoint",
		"asset_ids": []int64{assetID},
	})
	missingResult, err := tools.addFinding().Call(context.Background(), missingEndpoint, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(missingResult.Flatten(), "必须提供实际受影响服务的 target_endpoint") {
		t.Fatalf("honeypot task accepted an unbound finding: %s", missingResult.Flatten())
	}
	payload, _ := json.Marshal(map[string]any{
		"vulnclass": "fixture", "severity": "high", "summary": "must not persist",
		"asset_ids":       []int64{assetID},
		"target_endpoint": map[string]any{"asset_id": assetID, "port": 8443, "scheme": "https"},
	})
	result, err := tools.addFinding().Call(context.Background(), payload, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(result.Flatten(), db.ErrFindingTargetHoneypotAvoided.Error()) {
		t.Fatalf("avoided endpoint was accepted: %s", result.Flatten())
	}
	findings, err := tools.ts.ListByKind(db.KindFinding, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("avoided endpoint created findings: %+v", findings)
	}

	otherAssetID, err := d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL:    "https://finding-honeypot-gate.example.test:9443",
		TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, otherAssetID) })
	otherPayload, _ := json.Marshal(map[string]any{
		"vulnclass": "fixture", "severity": "low", "summary": "other service remains testable",
		"asset_ids":       []int64{otherAssetID},
		"target_endpoint": map[string]any{"asset_id": otherAssetID, "port": 9443, "scheme": "https"},
	})
	otherResult, err := tools.addFinding().Call(context.Background(), otherPayload, nil)
	if err != nil || !strings.Contains(otherResult.Flatten(), `"status":"pending"`) {
		t.Fatalf("other service should remain reportable: err=%v result=%s", err, otherResult.Flatten())
	}
}

func TestFindingReportsRejectEndpointAvoidedAfterFindingWasRecorded(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("蜜罐端点报告回溯门禁", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	assetID, err := d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL:    "https://finding-honeypot-delivery.example.test:9443",
		TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, assetID) })
	store := d.Exploration(task.ExplorationID)
	finding, err := store.RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID: task.ID, AssetIDs: []int64{assetID}, Severity: "high", Summary: "fixture",
		TargetEndpoint: &db.FindingTargetEndpoint{AssetID: assetID, Port: 9443, Scheme: "https"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecordAndAvoidTaskTargetHoneypot(db.TaskTargetHoneypotInput{
		TaskID: task.ID, AssetID: assetID, Port: 9443, Scheme: "https",
		Source: "detector", Signal: "interaction_trap", Confidence: "high",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.GetFindingDeliveryReport(task.ID, finding.FindingID); !errors.Is(err, db.ErrFindingTargetHoneypotAvoided) {
		t.Fatalf("delivery read error = %v, want avoided endpoint error", err)
	}
	if err := d.SaveFindingDeliveryReport(context.Background(), task.ID, finding.FindingID, 0, "report", "vector"); !errors.Is(err, db.ErrFindingTargetHoneypotAvoided) {
		t.Fatalf("delivery save error = %v, want avoided endpoint error", err)
	}
	if _, err := d.SetFindingReportsByNodeID(context.Background(), finding.NodeID, "detail", "delivery", "vector", 0); !errors.Is(err, db.ErrFindingTargetHoneypotAvoided) {
		t.Fatalf("agent report save error = %v, want avoided endpoint error", err)
	}
	if _, err := d.SetFindingReportVersionByNodeID(context.Background(), finding.NodeID, "detail", nil); !errors.Is(err, db.ErrFindingTargetHoneypotAvoided) {
		t.Fatalf("detailed report save error = %v, want avoided endpoint error", err)
	}
}

func TestFindingOnUnmarkedEndpointSurvivesOtherPortHoneypotCluster(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("跨端口蜜罐线索不阻断正常漏洞", "fixture", db.TaskCreateOptions{
		AntiHoneypotEnabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	const host = "cluster-scope.example.test"
	for _, observation := range []struct {
		port   int
		signal string
	}{
		{port: 9101, signal: "interaction_trap"},
		{port: 9102, signal: "deception_fingerprint"},
		{port: 9103, signal: "inconsistent_service"},
	} {
		assetID, err := d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
			URL: fmt.Sprintf("https://%s:%d", host, observation.port), TaskID: task.ID,
		})
		if err != nil {
			t.Fatal(err)
		}
		decision, err := d.RecordTaskTargetHoneypotWithDecision(db.TaskTargetHoneypotInput{
			TaskID: task.ID, AssetID: assetID, Port: observation.port, Scheme: "https",
			Source: "detector", Signal: observation.signal, Confidence: "medium",
		})
		if err != nil {
			t.Fatal(err)
		}
		if observation.port == 9103 && !decision.AssetClusterCorroborated {
			t.Fatal("expected separate-port evidence to corroborate the host cluster")
		}
	}

	assetID, err := d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL: fmt.Sprintf("https://%s:9443", host), TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	recorded, err := d.Exploration(task.ExplorationID).RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID: task.ID, AssetIDs: []int64{assetID}, Severity: "high", Summary: "vulnerable control service",
		TargetEndpoint: &db.FindingTargetEndpoint{AssetID: assetID, Port: 9443, Scheme: "https"},
	})
	if err != nil {
		t.Fatalf("unmarked endpoint on a host with honeypot signals should remain testable: %v", err)
	}
	if suppressed, err := d.FindingTargetHoneypotSuppressed(recorded.FindingID); err != nil || suppressed {
		t.Fatalf("finding on an unmarked endpoint suppression=%v err=%v; want reportable", suppressed, err)
	}
	reportable, err := d.ReportableFindingNodeIDs(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reportable[recorded.NodeID]; !ok {
		t.Fatal("finding on an unmarked endpoint was excluded from task reports")
	}
}
