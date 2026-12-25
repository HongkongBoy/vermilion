package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/runner"
)

func TestValidateTargetTCPScanRange(t *testing.T) {
	for _, test := range []struct {
		name      string
		startPort int
		endPort   int
		wantError bool
	}{
		{name: "first port", startPort: 1, endPort: 1},
		{name: "last port", startPort: 65535, endPort: 65535},
		{name: "maximum chunk", startPort: 100, endPort: 100 + maxTargetTCPScanPortsPerCall - 1},
		{name: "zero start", startPort: 0, endPort: 1, wantError: true},
		{name: "reversed", startPort: 2, endPort: 1, wantError: true},
		{name: "too many", startPort: 1, endPort: maxTargetTCPScanPortsPerCall + 1, wantError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := validateTargetTCPScanRange(test.startPort, test.endPort)
			if (err != nil) != test.wantError {
				t.Fatalf("validate range error=%v wantError=%v", err, test.wantError)
			}
		})
	}
}

func TestTargetTCPScanToolDescribesServiceHandoff(t *testing.T) {
	description := NewToolSet(nil, "worker").scanAuthorizedTCPPortRange().Description()
	for _, required := range []string{
		"insert_assets",
		"open_ports",
		"omitted_open_ports",
		"Runner Read",
		"probe_target_honeypot_services",
		"不要按端口号猜测服务或蜜罐结论",
	} {
		if !strings.Contains(description, required) {
			t.Errorf("TCP scan tool description is missing handoff instruction %q", required)
		}
	}
}

func TestTargetTCPScanHostUsesOnlyCurrentIntentIPAssets(t *testing.T) {
	assets := []db.IntentAsset{
		{IntentID: 11, Type: "ip", Label: "192.0.2.9"},
		{IntentID: 12, Type: "ip", Label: "198.51.100.4"},
		{IntentID: 11, Type: "ip", Label: "192.0.2.9", Inherited: true},
		{IntentID: 11, Type: "service", Label: "https://203.0.113.8/"},
	}
	host, err := targetTCPScanHost(assets, 11)
	if err != nil || host != "192.0.2.9" {
		t.Fatalf("host=%q err=%v", host, err)
	}

	assets = append(assets, db.IntentAsset{IntentID: 11, Type: "ip", Label: "203.0.113.8"})
	if _, err := targetTCPScanHost(assets, 11); err == nil {
		t.Fatal("multiple current-intent IP targets were accepted")
	}
}

func TestClassifyTCPPortProbePreservesUnknownTunnelFailures(t *testing.T) {
	for _, test := range []struct {
		name        string
		response    runner.ProbeResponse
		probeErr    error
		scanErr     error
		wantStatus  string
		wantConnect string
	}{
		{name: "open", response: runner.ProbeResponse{ConnectStatus: "open"}, wantStatus: "open", wantConnect: "open"},
		{name: "closed", response: runner.ProbeResponse{ConnectStatus: "closed", IsError: true}, wantStatus: "closed", wantConnect: "closed"},
		{name: "filtered", response: runner.ProbeResponse{ConnectStatus: "filtered", IsError: true}, wantStatus: "filtered", wantConnect: "filtered"},
		{name: "connect timeout", response: runner.ProbeResponse{ConnectStatus: "timeout", IsError: true}, wantStatus: "filtered", wantConnect: "timeout"},
		{name: "generic proxy failure", response: runner.ProbeResponse{ConnectStatus: "unknown", IsError: true}, wantStatus: "unknown", wantConnect: "unknown"},
		{name: "request timeout", probeErr: context.DeadlineExceeded, wantStatus: "timeout", wantConnect: "timeout"},
		{name: "task cancellation", scanErr: context.Canceled, wantStatus: "interrupted", wantConnect: "unknown"},
	} {
		t.Run(test.name, func(t *testing.T) {
			status, connectStatus := classifyTCPPortProbe(test.response, test.probeErr, test.scanErr)
			if status != test.wantStatus || connectStatus != test.wantConnect {
				t.Fatalf("status=%q connectStatus=%q want %q/%q", status, connectStatus, test.wantStatus, test.wantConnect)
			}
		})
	}
}
