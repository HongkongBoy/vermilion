package db

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestFindingTargetEndpointMatchesPathAssetBySchemeHostPort(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Error(err)
		}
	})
	task, err := d.CreateTask("蜜罐端点匹配", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.DeleteTask(task.ID); err != nil {
			t.Error(err)
		}
	})
	host := fmt.Sprintf("honeypot-endpoint-%x.invalid", time.Now().UnixNano())
	serviceID, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: "http://" + host + ":18006", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	pathID, err := assets.UpsertEndpoint(UpsertEndpointReq{URL: "http://" + host + ":18006/api/v2/admin/users", Method: "GET", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	otherServiceID, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: "http://" + host + ":18007", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := assets.DeleteByIDs([]int64{serviceID, pathID, otherServiceID}); err != nil {
			t.Error(err)
		}
	})
	store := d.Exploration(task.ExplorationID)
	recorded, err := store.RecordFinding(context.Background(), RecordFindingInput{
		TaskID: task.ID, VulnClass: "fixture", Name: "service endpoint", Severity: "high", Summary: "service endpoint",
		Evidence: "service endpoint evidence", AssetIDs: []int64{serviceID},
		TargetEndpoint: &FindingTargetEndpoint{AssetID: serviceID, Port: 18006, Scheme: "http"},
	})
	if err != nil {
		t.Fatal(err)
	}
	other, err := store.RecordFinding(context.Background(), RecordFindingInput{
		TaskID: task.ID, VulnClass: "fixture", Name: "other port", Severity: "medium", Summary: "other port",
		Evidence: "other port evidence", AssetIDs: []int64{otherServiceID},
		TargetEndpoint: &FindingTargetEndpoint{AssetID: otherServiceID, Port: 18007, Scheme: "http"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecordAndAvoidTaskTargetHoneypot(TaskTargetHoneypotInput{
		TaskID: task.ID, AssetID: pathID, Port: 18006, Scheme: "http",
		Source: "detector", Signal: "interaction_trap", Confidence: "high",
	}); err != nil {
		t.Fatal(err)
	}
	if suppressed, err := d.FindingTargetHoneypotSuppressed(recorded.FindingID); err != nil || !suppressed {
		t.Fatalf("same scheme://host:port path asset avoidance not applied: suppressed=%v err=%v", suppressed, err)
	}
	if suspected, err := d.FindingTargetHoneypotSuspected(recorded.FindingID); err != nil || !suspected {
		t.Fatalf("same scheme://host:port finding not marked: suspected=%v err=%v", suspected, err)
	}
	if suspected, err := d.FindingTargetHoneypotSuspected(other.FindingID); err != nil || suspected {
		t.Fatalf("other port should not be marked: suspected=%v err=%v", suspected, err)
	}
	labels, err := d.FindingHoneypotWarningLabels(task.ID)
	if err != nil || labels[recorded.NodeID] != "【蜜罐】" || labels[other.NodeID] != "" {
		t.Fatalf("warning labels=%v err=%v", labels, err)
	}
	reportable, err := d.ReportableFindingNodeIDs(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, hidden := reportable[recorded.NodeID]; hidden {
		t.Fatal("avoided endpoint finding remained reportable")
	}
	if _, visible := reportable[other.NodeID]; !visible {
		t.Fatal("finding on another port was suppressed")
	}
	if _, err := store.RecordFinding(context.Background(), RecordFindingInput{
		TaskID: task.ID, VulnClass: "fixture", Name: "late finding", Severity: "high", Summary: "late finding",
		Evidence: "late finding evidence", AssetIDs: []int64{serviceID},
		TargetEndpoint: &FindingTargetEndpoint{AssetID: serviceID, Port: 18006, Scheme: "http"},
	}); !errors.Is(err, ErrFindingTargetHoneypotAvoided) {
		t.Fatalf("avoided endpoint accepted a new service-asset finding: %v", err)
	}
}

func TestNormalizeFindingTargetEndpoint(t *testing.T) {
	endpoint, err := normalizeFindingTargetEndpoint(&FindingTargetEndpoint{
		AssetID: 7,
		Port:    8443,
		Scheme:  " HTTPS ",
	})
	if err != nil {
		t.Fatal(err)
	}
	if endpoint.AssetID != 7 || endpoint.Port != 8443 || endpoint.Scheme != "https" {
		t.Fatalf("normalized endpoint = %#v", endpoint)
	}

	for _, endpoint := range []*FindingTargetEndpoint{
		{AssetID: 0, Port: 443, Scheme: "https"},
		{AssetID: 7, Port: 0, Scheme: "https"},
		{AssetID: 7, Port: 443, Scheme: "udp"},
	} {
		if _, err := normalizeFindingTargetEndpoint(endpoint); err == nil {
			t.Fatalf("invalid endpoint accepted: %#v", endpoint)
		}
	}
}

func TestFindingEndpointInAssets(t *testing.T) {
	endpoint := &FindingTargetEndpoint{AssetID: 9, Port: 443, Scheme: "https"}
	if !findingEndpointInAssets(endpoint, []int64{8, 9}) {
		t.Fatal("matching endpoint asset must be accepted")
	}
	if findingEndpointInAssets(endpoint, []int64{8}) {
		t.Fatal("unanchored endpoint must be rejected")
	}
	if !findingEndpointInAssets(nil, nil) {
		t.Fatal("legacy finding without endpoint must remain compatible")
	}
}
