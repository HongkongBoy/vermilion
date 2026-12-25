package agent

import (
	"context"
	"net/http"
	"testing"

	"github.com/wpsec/ARTEX-local/db"
	runnerpkg "github.com/wpsec/ARTEX-local/runner"
)

type targetHoneypotHTTPProbeFake struct {
	runs     []WorkerCommandRun
	requests []runnerpkg.HTTPRequest
	response runnerpkg.HTTPResponse
	err      error
}

func (f *targetHoneypotHTTPProbeFake) ExecuteHTTP(_ context.Context, run WorkerCommandRun, request runnerpkg.HTTPRequest) (runnerpkg.HTTPResponse, error) {
	f.runs = append(f.runs, run)
	f.requests = append(f.requests, request)
	return f.response, f.err
}

type targetHoneypotTCPProbeFake struct {
	response runnerpkg.ProbeResponse
	err      error
}

func (f targetHoneypotTCPProbeFake) ExecuteTCPProbe(context.Context, WorkerCommandRun, runnerpkg.ProbeRequest) (runnerpkg.ProbeResponse, error) {
	return f.response, f.err
}

func TestWorkerProbesUnknownTCPServiceWithReadOnlyHTTPFallback(t *testing.T) {
	applicationRequestSent := true
	tests := []struct {
		name            string
		application     string
		probe           runnerpkg.ProbeResponse
		wantURL         string
		wantHTTPCall    bool
		wantTLSOverride bool
	}{
		{
			name:         "plaintext HTTP endpoint",
			probe:        runnerpkg.ProbeResponse{Kind: "tls", IsError: true, Error: "TLS 握手未完成"},
			wantURL:      "http://192.0.2.10:8088/",
			wantHTTPCall: true,
		},
		{
			name: "TLS web endpoint",
			probe: runnerpkg.ProbeResponse{
				Kind: "tls", TLS: &runnerpkg.ProbeTLSInfo{Version: "TLS 1.3", ALPN: "h2"},
				Timing: &runnerpkg.ProbeTiming{EgressTunnelMS: 12, ProbeTotalMS: 18},
			},
			wantURL:         "https://192.0.2.10:8088/",
			wantHTTPCall:    true,
			wantTLSOverride: true,
		},
		{
			name:        "known application protocol",
			application: "redis",
			probe:       runnerpkg.ProbeResponse{Kind: "tls", IsError: true, Error: "TLS 握手未完成"},
		},
		{
			name:        "known application protocol read timeout",
			application: "redis",
			probe: runnerpkg.ProbeResponse{
				Kind: "tls", ApplicationRequestSent: &applicationRequestSent,
				ResponsePhase: "application_protocol", ResponseTermination: "timeout",
			},
		},
		{
			name:  "non HTTP ALPN",
			probe: runnerpkg.ProbeResponse{Kind: "tls", TLS: &runnerpkg.ProbeTLSInfo{Version: "TLS 1.3", ALPN: "custom/1"}},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			httpProbe := &targetHoneypotHTTPProbeFake{response: runnerpkg.HTTPResponse{
				Status: 200, Body: "<title>Test console</title>",
				HoneypotEvidence: &runnerpkg.HoneypotEvidence{
					Status: 200, Headers: map[string][]string{"Content-Type": {"text/html"}},
					Body: []byte("<title>Test console</title>"),
				},
				HoneypotSignals: []runnerpkg.HoneypotSignal{{Signal: "interaction_trap", Confidence: "high"}},
			}}
			tcpProbe := targetHoneypotTCPProbeFake{response: test.probe}
			var reported TargetHoneypotTCPDetection
			reports := 0
			worker := &Worker{targetHoneypotTCPReporter: func(detection TargetHoneypotTCPDetection) (TargetHoneypotReportResult, error) {
				reported = detection
				reports++
				return TargetHoneypotReportResult{Status: "suspected"}, nil
			}}
			commandRun := WorkerCommandRun{
				TaskID: 71, IntentID: 9,
				TargetHoneypotDetectionReporter: func(TargetHoneypotHTTPDetection) (TargetHoneypotReportResult, error) {
					t.Fatal("fallback HTTP request must attach to its TCP risk instead of reporting a duplicate HTTP risk")
					return TargetHoneypotReportResult{}, nil
				},
			}
			result, err := worker.probeTargetHoneypotService(context.Background(), 71, 9, commandRun,
				db.TaskTargetHoneypotProbeTarget{RiskID: 42, AssetID: 13, Host: "192.0.2.10", Port: 8088, Scheme: "tcp", ApplicationProtocol: test.application},
				httpProbe, true, tcpProbe, true)
			if err != nil {
				t.Fatal(err)
			}
			if reports != 1 {
				t.Fatalf("TCP evidence reports=%d, want 1", reports)
			}
			if reported.ProbeTiming != test.probe.Timing ||
				reported.ResponsePhase != test.probe.ResponsePhase || result["response_phase"] != test.probe.ResponsePhase ||
				reported.ResponseTermination != test.probe.ResponseTermination || result["response_termination"] != test.probe.ResponseTermination {
				t.Fatalf("TCP response phase/termination was not propagated: detection=%q/%q result=%v/%v",
					reported.ResponsePhase, reported.ResponseTermination, result["response_phase"], result["response_termination"])
			}
			if len(httpProbe.requests) != 1 && test.wantHTTPCall || len(httpProbe.requests) != 0 && !test.wantHTTPCall {
				t.Fatalf("HTTP calls=%d, wantHTTPCall=%v", len(httpProbe.requests), test.wantHTTPCall)
			}
			if !test.wantHTTPCall {
				if reported.HTTPURL != "" {
					t.Fatalf("unexpected HTTP evidence: %+v", reported)
				}
				return
			}
			request := httpProbe.requests[0]
			if request.Method != http.MethodGet || request.URL != test.wantURL || !request.CaptureHoneypotEvidence ||
				request.AllowInvalidTLSCert != test.wantTLSOverride || request.Headers["Accept"] == "" {
				t.Fatalf("fallback request=%+v", request)
			}
			if httpProbe.runs[0].TargetHoneypotDetectionReporter != nil {
				t.Fatal("fallback HTTP request retained a reporter that would create a duplicate endpoint risk")
			}
			if !reported.HTTPProbeAttempted || reported.HTTPProbeFailed || reported.HTTPAllowInvalidTLSCert != test.wantTLSOverride ||
				reported.HTTPDetectionSignal != "interaction_trap" || reported.HTTPDetectionConfidence != "high" ||
				reported.HTTPURL != test.wantURL || reported.HTTPMethod != http.MethodGet || reported.HTTPRequestHeaders["Accept"] != request.Headers["Accept"] || reported.HTTPStatus != 200 ||
				string(reported.HTTPBody) != "<title>Test console</title>" || reported.HTTPHeaders["Content-Type"][0] != "text/html" {
				t.Fatalf("combined TCP/HTTP evidence=%+v", reported)
			}
			if result["http_status"] != 200 || result["http_probe_url"] != test.wantURL {
				t.Fatalf("tool result did not expose fallback result: %+v", result)
			}
		})
	}
}

func TestWorkerReportsFailedHTTPSFallbackWithoutTreatingItAsEvidence(t *testing.T) {
	httpProbe := &targetHoneypotHTTPProbeFake{response: runnerpkg.HTTPResponse{IsError: true}}
	worker := &Worker{targetHoneypotTCPReporter: func(detection TargetHoneypotTCPDetection) (TargetHoneypotReportResult, error) {
		if !detection.HTTPProbeAttempted || !detection.HTTPProbeFailed || detection.HTTPAllowInvalidTLSCert || detection.HTTPURL != "" {
			t.Fatalf("failed HTTPS fallback was not reported as a failed probe: %+v", detection)
		}
		return TargetHoneypotReportResult{Status: "suspected"}, nil
	}}
	_, err := worker.probeTargetHoneypotService(context.Background(), 71, 9, WorkerCommandRun{},
		db.TaskTargetHoneypotProbeTarget{RiskID: 42, AssetID: 13, Host: "192.0.2.10", Port: 8088, Scheme: "tcp"},
		httpProbe, true, targetHoneypotTCPProbeFake{response: runnerpkg.ProbeResponse{
			Kind: "tls", TLS: &runnerpkg.ProbeTLSInfo{Version: "TLS 1.3", ALPN: "http/1.1"},
		}}, true)
	if err != nil {
		t.Fatal(err)
	}
}

func TestWorkerClassifiesTargetConnectionCloseAsNoResponse(t *testing.T) {
	httpProbe := &targetHoneypotHTTPProbeFake{response: runnerpkg.HTTPResponse{IsError: true, Error: "HTTP 请求失败"}}
	worker := &Worker{}
	result, err := worker.probeTargetHoneypotService(context.Background(), 71, 9, WorkerCommandRun{},
		db.TaskTargetHoneypotProbeTarget{RiskID: 42, AssetID: 13, Host: "192.0.2.10", Port: 8088, Scheme: "tcp"},
		httpProbe, true, targetHoneypotTCPProbeFake{response: runnerpkg.ProbeResponse{
			Kind: "tls", IsError: true, Error: "TLS 握手未完成",
		}}, true)
	if err != nil {
		t.Fatal(err)
	}
	if result["observation_status"] != "no_response" {
		t.Fatalf("target connection-close status=%v, want no_response", result["observation_status"])
	}
}

func TestWorkerKeepsRunnerIntegrityFailureAsFailedObservation(t *testing.T) {
	httpProbe := &targetHoneypotHTTPProbeFake{response: runnerpkg.HTTPResponse{
		IsError: true, Error: "HTTP 请求失败",
		IntegrityEvent: &runnerpkg.IntegrityEvent{Type: "runner_workspace_symlink"},
	}}
	worker := &Worker{}
	result, err := worker.probeTargetHoneypotService(context.Background(), 71, 9, WorkerCommandRun{},
		db.TaskTargetHoneypotProbeTarget{RiskID: 42, AssetID: 13, Host: "192.0.2.10", Port: 8088, Scheme: "tcp"},
		httpProbe, true, targetHoneypotTCPProbeFake{response: runnerpkg.ProbeResponse{
			Kind: "tls", IsError: true, Error: "TLS 握手未完成",
		}}, true)
	if err != nil {
		t.Fatal(err)
	}
	if result["observation_status"] != "failed" {
		t.Fatalf("Runner integrity status=%v, want failed", result["observation_status"])
	}
}

func TestWorkerCombinesHTTPSExchangeWithTLSObservation(t *testing.T) {
	httpProbe := &targetHoneypotHTTPProbeFake{response: runnerpkg.HTTPResponse{
		Status: 200, Body: "<title>service</title>",
		HoneypotEvidence: &runnerpkg.HoneypotEvidence{
			Status: 200, Headers: map[string][]string{"Content-Type": {"text/html"}},
			Body: []byte("<title>service</title>"),
		},
	}}
	tlsObservation := &runnerpkg.ProbeTLSInfo{
		Version: "TLS 1.3", ALPN: "http/1.1", Subject: "CN=fixture.internal",
		SHA256Fingerprint: "fixture-fingerprint",
	}
	tcpProbe := targetHoneypotTCPProbeFake{response: runnerpkg.ProbeResponse{Kind: "tls", TLS: tlsObservation}}
	commandRun := WorkerCommandRun{
		TaskID: 71, IntentID: 9,
		TargetHoneypotDetectionReporter: func(TargetHoneypotHTTPDetection) (TargetHoneypotReportResult, error) {
			return TargetHoneypotReportResult{Status: "suspected"}, nil
		},
	}
	worker := &Worker{}
	result, err := worker.probeTargetHoneypotService(context.Background(), 71, 9, commandRun,
		db.TaskTargetHoneypotProbeTarget{
			RiskID: 42, AssetID: 13, Host: "192.0.2.10", Port: 8443, Scheme: "https",
			TargetURL: "https://192.0.2.10:8443/admin?view=console",
		}, httpProbe, true, tcpProbe, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(httpProbe.requests) != 1 || httpProbe.requests[0].URL != "https://192.0.2.10:8443/" ||
		!httpProbe.requests[0].AllowInvalidTLSCert || !httpProbe.requests[0].CaptureHoneypotEvidence {
		t.Fatalf("HTTPS probe request=%+v", httpProbe.requests)
	}
	if len(httpProbe.runs) != 1 || httpProbe.runs[0].TargetHoneypotDetectionReporter == nil ||
		httpProbe.runs[0].TargetHoneypotTCPProbe == nil || httpProbe.runs[0].TargetHoneypotTCPProbe.TLS == nil ||
		httpProbe.runs[0].TargetHoneypotTCPProbe.TLS.SHA256Fingerprint != tlsObservation.SHA256Fingerprint {
		t.Fatalf("HTTP reporter did not receive the TLS observation: %+v", httpProbe.runs)
	}
	if result["http_status"] != 200 || result["response_body"] != "<title>service</title>" {
		t.Fatalf("HTTPS probe result=%+v", result)
	}
}

func TestWorkerProbesLLMSelectedHTTPSPath(t *testing.T) {
	httpProbe := &targetHoneypotHTTPProbeFake{response: runnerpkg.HTTPResponse{
		Status: 200, Body: `{"service":"fixture"}`,
		HoneypotEvidence: &runnerpkg.HoneypotEvidence{
			Status: 200, Headers: map[string][]string{"Content-Type": {"application/json"}},
			Body: []byte(`{"service":"fixture"}`),
		},
	}}
	tcpProbe := targetHoneypotTCPProbeFake{response: runnerpkg.ProbeResponse{Kind: "tls", TLS: &runnerpkg.ProbeTLSInfo{Version: "TLS 1.3", ALPN: "http/1.1"}}}
	commandRun := WorkerCommandRun{
		TaskID: 71, IntentID: 9,
		TargetHoneypotDetectionReporter: func(TargetHoneypotHTTPDetection) (TargetHoneypotReportResult, error) {
			return TargetHoneypotReportResult{Status: "suspected"}, nil
		},
	}
	worker := &Worker{}
	result, err := worker.probeTargetHoneypotServiceAtPath(context.Background(), 71, 9, commandRun,
		db.TaskTargetHoneypotProbeTarget{
			RiskID: 42, AssetID: 13, Host: "192.0.2.10", Port: 8443, Scheme: "https",
		}, "/admin/login", httpProbe, tcpProbe, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(httpProbe.requests) != 1 || httpProbe.requests[0].Method != "GET" ||
		httpProbe.requests[0].URL != "https://192.0.2.10:8443/admin/login" ||
		!httpProbe.requests[0].AllowInvalidTLSCert || !httpProbe.requests[0].CaptureHoneypotEvidence {
		t.Fatalf("LLM-selected HTTPS request=%+v", httpProbe.requests)
	}
	if len(httpProbe.runs) != 1 || httpProbe.runs[0].TargetHoneypotDetectionReporter == nil ||
		httpProbe.runs[0].TargetHoneypotTCPProbe == nil || httpProbe.runs[0].TargetHoneypotTCPProbe.TLS == nil {
		t.Fatalf("selected path did not retain the endpoint evidence reporters: %+v", httpProbe.runs)
	}
	if result["http_status"] != 200 || result["response_body"] != `{"service":"fixture"}` {
		t.Fatalf("LLM-selected HTTPS result=%+v", result)
	}
}

func TestWorkerConfiguresTaskBoundHoneypotPathProbe(t *testing.T) {
	httpProbe := &targetHoneypotHTTPProbeFake{response: runnerpkg.HTTPResponse{Status: 200, Body: `{"service":"fixture"}`}}
	worker := &Worker{targetHoneypotReporter: func(TargetHoneypotSignal) (TargetHoneypotReportResult, error) {
		return TargetHoneypotReportResult{Status: "suspected"}, nil
	}}
	tools := NewToolSet(nil, "worker")
	worker.configureTargetHoneypotServiceProbes(tools, 71, 9, WorkerCommandRun{}, httpProbe, true, nil, false)
	if tools.targetHoneypotServicePathProbe == nil {
		t.Fatal("worker did not configure the task-bound HTTP path probe")
	}
	target := db.TaskTargetHoneypotProbeTarget{RiskID: 42, AssetID: 13, Host: "192.0.2.10", Port: 8443, Scheme: "https"}
	result, err := tools.targetHoneypotServicePathProbe(context.Background(), target, "/robots.txt")
	if err != nil {
		t.Fatal(err)
	}
	if len(httpProbe.requests) != 1 || httpProbe.requests[0].Method != "GET" ||
		httpProbe.requests[0].URL != "https://192.0.2.10:8443/robots.txt" || !httpProbe.requests[0].AllowInvalidTLSCert {
		t.Fatalf("configured HTTPS path probe request=%+v", httpProbe.requests)
	}
	if result["http_status"] != 200 {
		t.Fatalf("configured HTTPS path probe result=%+v", result)
	}
}

func TestTargetHoneypotProbePathRejectsUnsafePaths(t *testing.T) {
	for _, rawPath := range []string{
		"", "https://example.test/login", "//example.test/login", "/../admin", "/a/./b",
		"/login?next=/admin", "/login#fragment", "/%2e%2e/admin", "/%252e%252e/admin",
		"/a%2fb", "/a%5cb", "/a//b", "/a\\b", "/bad\npath",
	} {
		if path, err := targetHoneypotProbePath(rawPath); err == nil {
			t.Errorf("targetHoneypotProbePath(%q) = %q, want error", rawPath, path)
		}
	}
	for rawPath, want := range map[string]string{
		"/": "/", "/login": "/login", "/api/v1/users/": "/api/v1/users/", "/hello%20world": "/hello world",
	} {
		if got, err := targetHoneypotProbePath(rawPath); err != nil || got != want {
			t.Errorf("targetHoneypotProbePath(%q) = %q, %v; want %q", rawPath, got, err, want)
		}
	}
	got, err := targetHoneypotProbeURLWithPath("2001:db8::10", 8443, "https", "/api/status")
	if err != nil || got != "https://[2001:db8::10]:8443/api/status" {
		t.Fatalf("IPv6 probe URL=%q, err=%v", got, err)
	}
}
