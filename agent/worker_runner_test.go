package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	runnerpkg "github.com/wpsec/ARTEX-local/runner"
)

func TestHardenedHostRunnerUsesMinimalEnvironment(t *testing.T) {
	t.Setenv("ARTEX_TEST_CONTROL_SECRET", "must-not-reach-worker")
	run := WorkerCommandRun{WorkingDir: t.TempDir()}
	input, err := json.Marshal(map[string]any{"command": "printf '%s' \"${ARTEX_TEST_CONTROL_SECRET-unset}\""})
	if err != nil {
		t.Fatal(err)
	}
	result, err := runHardenedHostBash(context.Background(), input, &actool.ToolContext{WorkingDir: run.WorkingDir}, run)
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError {
		t.Fatalf("runner error: %s", result.Flatten())
	}
	if got := strings.TrimSpace(result.Flatten()); got != "unset" {
		t.Fatalf("control-plane test variable leaked into command environment: %q", got)
	}
}

func TestHardenedHostRunnerDoesNotAdvertiseBackgroundExecution(t *testing.T) {
	runner := HardenedHostWorkerCommandRunner{}
	schema := runner.BashTool(WorkerCommandRun{WorkingDir: t.TempDir()}).InputSchema()
	properties, ok := schema["properties"].(map[string]any)
	if !ok {
		t.Fatal("missing Bash schema properties")
	}
	if _, exists := properties["run_in_background"]; exists {
		t.Fatal("hardened runner must not expose background execution")
	}
}

func TestOnlyRemoteRunnerUsesDedicatedIsolatedWorkspace(t *testing.T) {
	if runnerUsesIsolatedWorkspace(DirectWorkerCommandRunner{}) {
		t.Fatal("direct runner must retain the control-plane workspace behavior")
	}
	if IsDedicatedWorkerCommandRunner(DirectWorkerCommandRunner{}) {
		t.Fatal("direct runner must not satisfy the dedicated-runner boundary")
	}
	if runnerUsesIsolatedWorkspace(HardenedHostWorkerCommandRunner{}) {
		t.Fatal("hardened host runner is not a filesystem boundary")
	}
	if IsDedicatedWorkerCommandRunner(HardenedHostWorkerCommandRunner{}) {
		t.Fatal("hardened host runner must not satisfy the dedicated-runner boundary")
	}
	if !runnerUsesIsolatedWorkspace(&RemoteWorkerCommandRunner{}) {
		t.Fatal("remote runner must select the isolated workspace path")
	}
	if !IsDedicatedWorkerCommandRunner(&RemoteWorkerCommandRunner{}) {
		t.Fatal("remote runner must satisfy the dedicated-runner boundary")
	}
}

func TestIsolatedWorkerDisablesLocalWebFetch(t *testing.T) {
	if allowsLocalWebFetch(false, true) {
		t.Fatal("isolated Runner must not leave WebFetch in the control plane")
	}
	if allowsLocalWebFetch(true, false) {
		t.Fatal("network-restricted task must not enable local WebFetch")
	}
	if !allowsLocalWebFetch(false, false) {
		t.Fatal("compatibility worker unexpectedly lost local WebFetch")
	}
}

func TestIsolatedWorkerExcludesLocalWAFProbe(t *testing.T) {
	toolSet := NewToolSet(nil, "worker")
	toolSet.SetTaskID(1)
	toolSet.SetApprovedTaskServices([]approvedTaskService{{Host: "target.example", Port: 443, Scheme: "https"}})
	tools := toolSet.WorkerTools()
	if !containsWorkerTool(toolNames(tools), "detect_wafw00f") {
		t.Fatal("baseline worker tool set must expose the WAF probe")
	}
	if containsWorkerTool(toolNames(toolsExcept(tools, "detect_wafw00f")), "detect_wafw00f") {
		t.Fatal("isolated worker must not expose the control-plane WAF probe")
	}
}

func TestIsolatedMainAgentUsesRunnerToolBoundary(t *testing.T) {
	toolSet := NewToolSet(nil, "human")
	run := WorkerCommandRun{TaskID: 12, IntentID: mainAgentIntentID}
	tools := mainAgentTools(toolSet, &RemoteWorkerCommandRunner{}, run)
	for _, name := range []string{"Read", "Write", "Edit", "LS", "Bash"} {
		if !containsWorkerTool(toolNames(tools), name) {
			t.Fatalf("isolated main agent missing Runner tool %q", name)
		}
	}
	for _, name := range []string{"MultiEdit", "Glob", "Grep"} {
		if containsWorkerTool(toolNames(tools), name) {
			t.Fatalf("isolated main agent exposed local tool %q", name)
		}
	}
	if tools := mainAgentTools(toolSet, DirectWorkerCommandRunner{}, run); !containsWorkerTool(toolNames(tools), "MultiEdit") {
		t.Fatal("compatibility main agent unexpectedly lost local tools")
	}
}

func TestIsolatedPlannerUsesRunnerToolBoundary(t *testing.T) {
	toolSet := NewToolSet(nil, "planner")
	run := WorkerCommandRun{TaskID: 12, IntentID: mainAgentIntentID}
	tools := plannerTools(toolSet, &RemoteWorkerCommandRunner{}, run)
	for _, name := range []string{"Read", "Write", "Edit", "LS", "Bash"} {
		if !containsWorkerTool(toolNames(tools), name) {
			t.Fatalf("isolated planner missing Runner tool %q", name)
		}
	}
	for _, name := range []string{"MultiEdit", "Glob", "Grep"} {
		if containsWorkerTool(toolNames(tools), name) {
			t.Fatalf("isolated planner exposed local tool %q", name)
		}
	}
	if tools := plannerTools(toolSet, DirectWorkerCommandRunner{}, run); !containsWorkerTool(toolNames(tools), "MultiEdit") {
		t.Fatal("compatibility planner unexpectedly lost local tools")
	}
}

func TestRemoteRunnerReportsOnlyClassifiedIntegritySignal(t *testing.T) {
	runner := &RemoteWorkerCommandRunner{}
	var got RunnerIntegritySignal
	runner.SetRunnerIntegritySignalHandler(func(signal RunnerIntegritySignal) { got = signal })
	runner.reportIntegrity(WorkerCommandRun{TaskID: 12, IntentID: 34}, &runnerpkg.IntegrityEvent{Type: "runner_workspace_symlink", Detail: "classification=workspace_symlink"})
	if got.TaskID != 12 || got.IntentID != 34 || got.EventType != "runner_workspace_symlink" || got.Detail != "classification=workspace_symlink" {
		t.Fatalf("integrity signal = %+v", got)
	}
}

func TestRemoteRunnerRejectsNetworkWorkAfterIntegrityFailure(t *testing.T) {
	base := t.TempDir()
	workspace := filepath.Join(base, "workspace")
	publicKeyPath := filepath.Join(base, "public", "runner.pub")
	signer, err := runnerpkg.LoadOrCreateSigner(filepath.Join(base, "control", "private.key"), publicKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := runnerpkg.NewServer(runnerpkg.ServerConfig{PublicKeyPath: publicKeyPath, Workspace: workspace})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(workspace, "tasks"), filepath.Join(workspace, "unavailable")); err != nil {
		t.Fatal(err)
	}
	httpServer := httptest.NewServer(handler)
	defer httpServer.Close()
	client, err := runnerpkg.NewClient(httpServer.URL, signer)
	if err != nil {
		t.Fatal(err)
	}
	remote, err := NewRemoteWorkerCommandRunner(client)
	if err != nil {
		t.Fatal(err)
	}
	var signals []RunnerIntegritySignal
	remote.SetRunnerIntegritySignalHandler(func(signal RunnerIntegritySignal) { signals = append(signals, signal) })
	run := WorkerCommandRun{
		TaskID: 12, IntentID: 34,
		TargetHoneypotDetectionReporter: func(TargetHoneypotHTTPDetection) (TargetHoneypotReportResult, error) {
			t.Fatal("Runner integrity failure was forwarded as target evidence")
			return TargetHoneypotReportResult{}, nil
		},
	}
	response, err := remote.ExecuteHTTP(context.Background(), run, runnerpkg.HTTPRequest{
		Method: http.MethodGet, URL: "https://fixture.invalid",
	})
	if err != nil || !response.IsError || response.IntegrityEvent == nil || response.Status != 0 {
		t.Fatalf("HTTP did not fail at the integrity boundary: response=%+v err=%v", response, err)
	}
	probe, err := remote.ExecuteTCPProbe(context.Background(), run, runnerpkg.ProbeRequest{
		Host: "fixture.invalid", Port: 443, Kind: "banner",
	})
	if err == nil || len(probe.Data) > 0 {
		t.Fatalf("TCP did not fail at the integrity boundary: response=%+v err=%v", probe, err)
	}
	want := RunnerIntegritySignal{TaskID: 12, IntentID: 34, EventType: "runner_workspace_invalid", Detail: "classification=workspace_unavailable"}
	if len(signals) != 2 || signals[0] != want || signals[1] != want {
		t.Fatalf("want one scoped integrity event per stopped operation, got %+v", signals)
	}
}

func TestRemoteRunnerReportsRuntimeIntegritySignal(t *testing.T) {
	base := t.TempDir()
	workspace := filepath.Join(base, "workspace")
	signer, err := runnerpkg.LoadOrCreateSigner(filepath.Join(base, "control", "private.key"), filepath.Join(base, "public", "runner.pub"))
	if err != nil {
		t.Fatal(err)
	}
	handler, err := runnerpkg.NewServer(runnerpkg.ServerConfig{PublicKeyPath: filepath.Join(base, "public", "runner.pub"), Workspace: workspace})
	if err != nil {
		t.Fatal(err)
	}
	httpServer := httptest.NewServer(handler)
	defer httpServer.Close()
	client, err := runnerpkg.NewClient(httpServer.URL, signer)
	if err != nil {
		t.Fatal(err)
	}
	remote, err := NewRemoteWorkerCommandRunner(client)
	if err != nil {
		t.Fatal(err)
	}
	signals := make(chan RunnerIntegritySignal, 1)
	remote.SetRunnerIntegritySignalHandler(func(signal RunnerIntegritySignal) { signals <- signal })
	input, err := json.Marshal(map[string]any{"command": "printf ready > ready; sleep 10"})
	if err != nil {
		t.Fatal(err)
	}
	type commandResult struct {
		result actool.Result
		err    error
	}
	resultCh := make(chan commandResult, 1)
	run := WorkerCommandRun{TaskID: 12, IntentID: 34}
	commandCtx, cancelCommand := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelCommand()
	go func() {
		result, runErr := runRemoteBash(commandCtx, input, &actool.ToolContext{}, remote, run)
		resultCh <- commandResult{result: result, err: runErr}
	}()

	readyPath := filepath.Join(workspace, "tasks", "12", "i34", "ready")
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(readyPath); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("runner command did not create the isolated scratch marker")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := os.RemoveAll(filepath.Join(workspace, "tasks")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(workspace, "tasks")); err != nil {
		t.Fatal(err)
	}

	select {
	case result := <-resultCh:
		if result.err != nil {
			t.Fatal(result.err)
		}
		if !result.result.IsError || !strings.Contains(result.result.Flatten(), "environment integrity anomaly") {
			t.Fatalf("runtime integrity result = %+v", result.result)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("remote Worker did not return after the Runner integrity event")
	}
	select {
	case signal := <-signals:
		if signal.TaskID != run.TaskID || signal.IntentID != run.IntentID || signal.EventType != "runner_workspace_symlink" {
			t.Fatalf("runtime integrity signal = %+v", signal)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("remote Worker did not report the Runner integrity signal")
	}
}

func TestRemoteRunnerReportsSelfDeclaredHTTPExchangeToAssessment(t *testing.T) {
	base := t.TempDir()
	signer, err := runnerpkg.LoadOrCreateSigner(filepath.Join(base, "control", "private.key"), filepath.Join(base, "public", "runner.pub"))
	if err != nil {
		t.Fatal(err)
	}
	handler, err := runnerpkg.NewServer(runnerpkg.ServerConfig{PublicKeyPath: filepath.Join(base, "public", "runner.pub"), Workspace: filepath.Join(base, "workspace")})
	if err != nil {
		t.Fatal(err)
	}
	runnerServer := httptest.NewServer(handler)
	defer runnerServer.Close()
	client, err := runnerpkg.NewClient(runnerServer.URL, signer)
	if err != nil {
		t.Fatal(err)
	}
	remote, err := NewRemoteWorkerCommandRunner(client)
	if err != nil {
		t.Fatal(err)
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Honeypot", "enabled")
		_, _ = w.Write([]byte("test target"))
	}))
	defer target.Close()
	detections := make(chan TargetHoneypotHTTPDetection, 1)
	run := WorkerCommandRun{
		TaskID: 12, IntentID: 34,
		TargetHoneypotDetectionReporter: func(detection TargetHoneypotHTTPDetection) (TargetHoneypotReportResult, error) {
			detections <- detection
			return TargetHoneypotReportResult{Status: "avoided", AutomaticAvoidanceApplied: true}, nil
		},
	}
	response, err := remote.ExecuteHTTP(context.Background(), run, runnerpkg.HTTPRequest{Method: http.MethodGet, URL: target.URL})
	if err != nil {
		t.Fatal(err)
	}
	if !response.HoneypotAvoided {
		t.Fatal("remote Runner did not preserve the control-plane avoidance outcome")
	}
	select {
	case detection := <-detections:
		if detection.TaskID != run.TaskID || detection.IntentID != run.IntentID || detection.TargetURL != target.URL || detection.Signal != "service_observation" || detection.Confidence != "low" {
			t.Fatalf("detection=%+v", detection)
		}
	case <-time.After(time.Second):
		t.Fatal("remote Runner did not report the HTTP honeypot detection")
	}
}

func TestRemoteRunnerLeavesServiceMismatchForAssessment(t *testing.T) {
	base := t.TempDir()
	signer, err := runnerpkg.LoadOrCreateSigner(filepath.Join(base, "control", "private.key"), filepath.Join(base, "public", "runner.pub"))
	if err != nil {
		t.Fatal(err)
	}
	handler, err := runnerpkg.NewServer(runnerpkg.ServerConfig{PublicKeyPath: filepath.Join(base, "public", "runner.pub"), Workspace: filepath.Join(base, "workspace")})
	if err != nil {
		t.Fatal(err)
	}
	runnerServer := httptest.NewServer(handler)
	defer runnerServer.Close()
	client, err := runnerpkg.NewClient(runnerServer.URL, signer)
	if err != nil {
		t.Fatal(err)
	}
	remote, err := NewRemoteWorkerCommandRunner(client)
	if err != nil {
		t.Fatal(err)
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Server", "JSP3/2.0.14")
		w.Header().Set("X-HFish", "enabled")
		w.Header().Set("Ohc-Cache-Hit", "sample")
		w.Header().Set("Content-Md5", "invalid-digest")
		_, _ = w.Write([]byte("<title>Apache Tomcat/8.5.15</title>"))
	}))
	defer target.Close()

	var detections []TargetHoneypotHTTPDetection
	response, err := remote.ExecuteHTTP(context.Background(), WorkerCommandRun{
		TaskID: 12, IntentID: 34,
		TargetHoneypotDetectionReporter: func(detection TargetHoneypotHTTPDetection) (TargetHoneypotReportResult, error) {
			detections = append(detections, detection)
			return TargetHoneypotReportResult{Status: "suspected"}, nil
		},
	}, runnerpkg.HTTPRequest{Method: http.MethodGet, URL: target.URL})
	if err != nil {
		t.Fatal(err)
	}
	if response.HoneypotAvoided {
		t.Fatal("a single response signal must not avoid the endpoint")
	}
	if len(detections) != 1 || detections[0].Signal != "service_observation" || detections[0].Confidence != "low" {
		t.Fatalf("detections=%+v, want one raw service observation for the assessment engine", detections)
	}
}

func TestRemoteRunnerReportsUnclassifiedHTTPExchangeForLLMAssessment(t *testing.T) {
	base := t.TempDir()
	signer, err := runnerpkg.LoadOrCreateSigner(filepath.Join(base, "control", "private.key"), filepath.Join(base, "public", "runner.pub"))
	if err != nil {
		t.Fatal(err)
	}
	handler, err := runnerpkg.NewServer(runnerpkg.ServerConfig{PublicKeyPath: filepath.Join(base, "public", "runner.pub"), Workspace: filepath.Join(base, "workspace")})
	if err != nil {
		t.Fatal(err)
	}
	runnerServer := httptest.NewServer(handler)
	defer runnerServer.Close()
	client, err := runnerpkg.NewClient(runnerServer.URL, signer)
	if err != nil {
		t.Fatal(err)
	}
	remote, err := NewRemoteWorkerCommandRunner(client)
	if err != nil {
		t.Fatal(err)
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Fixture", "response-header")
		_, _ = w.Write([]byte("<title>Internal Device Console</title><main>Decoy records for a fictional plant</main>"))
	}))
	defer target.Close()

	detections := make(chan TargetHoneypotHTTPDetection, 1)
	run := WorkerCommandRun{
		TaskID: 12, IntentID: 34,
		TargetHoneypotTCPProbe: &runnerpkg.ProbeResponse{
			Kind: "banner", Data: []byte("SSH-2.0-fixture"),
		},
		TargetHoneypotDetectionReporter: func(detection TargetHoneypotHTTPDetection) (TargetHoneypotReportResult, error) {
			detections <- detection
			return TargetHoneypotReportResult{Status: "suspected"}, nil
		},
	}
	response, err := remote.ExecuteHTTP(context.Background(), run, runnerpkg.HTTPRequest{Method: http.MethodGet, URL: target.URL})
	if err != nil {
		t.Fatal(err)
	}
	if response.Body == "" || response.HoneypotEvidence != nil {
		t.Fatalf("worker response was lost or leaked internal evidence: %+v", response)
	}
	select {
	case detection := <-detections:
		if detection.Signal != "service_observation" || detection.Confidence != "low" ||
			!detection.HTTPProbeAttempted || detection.HTTPProbeFailed ||
			detection.ResponseStatus != http.StatusOK || !strings.Contains(string(detection.ResponseBody), "fictional plant") ||
			len(detection.ResponseHeaders["X-Fixture"]) != 1 || detection.ResponseHeaders["X-Fixture"][0] != "response-header" ||
			detection.TCPProbe == nil || detection.TCPProbe.Kind != "banner" || string(detection.TCPProbe.Data) != "SSH-2.0-fixture" {
			t.Fatalf("unclassified exchange was not preserved as LLM evidence: %+v", detection)
		}
	case <-time.After(time.Second):
		t.Fatal("Runner did not report an unclassified HTTP exchange")
	}
	observed, err := remote.ExecuteHTTP(context.Background(), WorkerCommandRun{TaskID: 12, IntentID: 34}, runnerpkg.HTTPRequest{
		Method: http.MethodGet, URL: target.URL, CaptureHoneypotEvidence: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if observed.HoneypotEvidence == nil || observed.HoneypotEvidence.Status != http.StatusOK ||
		!strings.Contains(string(observed.HoneypotEvidence.Body), "fictional plant") || len(observed.HoneypotEvidence.Headers["X-Fixture"]) != 1 {
		t.Fatalf("explicitly requested Runner evidence was not returned to the control plane: %+v", observed.HoneypotEvidence)
	}
}

func TestRemoteRunnerWithholdsHoneypotResponseWhenReportingFails(t *testing.T) {
	base := t.TempDir()
	signer, err := runnerpkg.LoadOrCreateSigner(filepath.Join(base, "control", "private.key"), filepath.Join(base, "public", "runner.pub"))
	if err != nil {
		t.Fatal(err)
	}
	handler, err := runnerpkg.NewServer(runnerpkg.ServerConfig{PublicKeyPath: filepath.Join(base, "public", "runner.pub"), Workspace: filepath.Join(base, "workspace")})
	if err != nil {
		t.Fatal(err)
	}
	runnerServer := httptest.NewServer(handler)
	defer runnerServer.Close()
	client, err := runnerpkg.NewClient(runnerServer.URL, signer)
	if err != nil {
		t.Fatal(err)
	}
	remote, err := NewRemoteWorkerCommandRunner(client)
	if err != nil {
		t.Fatal(err)
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Honeypot", "enabled")
		_, _ = w.Write([]byte("must not reach worker"))
	}))
	defer target.Close()

	response, err := remote.ExecuteHTTP(context.Background(), WorkerCommandRun{
		TaskID: 12, IntentID: 34,
		TargetHoneypotDetectionReporter: func(TargetHoneypotHTTPDetection) (TargetHoneypotReportResult, error) {
			return TargetHoneypotReportResult{}, errors.New("test report failure")
		},
	}, runnerpkg.HTTPRequest{Method: http.MethodGet, URL: target.URL})
	if err == nil {
		t.Fatal("expected failed honeypot report to fail the HTTP operation")
	}
	if response.Body != "" || response.HoneypotSignal != nil {
		t.Fatalf("response leaked after report failure: %+v", response)
	}
}

func TestRemoteRunnerProvidesScratchScopedFileTools(t *testing.T) {
	runner := &RemoteWorkerCommandRunner{}
	tools := runner.FileTools(WorkerCommandRun{TaskID: 12, IntentID: 34})
	if len(tools) != 4 {
		t.Fatalf("scratch file tools=%d, want 4", len(tools))
	}
	for _, want := range []string{"Read", "Write", "Edit", "LS"} {
		if !containsWorkerTool(toolNames(tools), want) {
			t.Fatalf("missing isolated scratch tool %q: %v", want, toolNames(tools))
		}
	}
}

func TestRemoteRunnerRequiresHealthyDedicatedEndpoint(t *testing.T) {
	base := t.TempDir()
	signer, err := runnerpkg.LoadOrCreateSigner(base+"/control/private.key", base+"/public/runner.pub")
	if err != nil {
		t.Fatal(err)
	}
	health := runnerpkg.HealthResponse{ProtocolVersion: runnerpkg.ProtocolVersion, Ready: true, NonRootRequired: true, ReadOnlyRootRequired: true, RootFilesystemReadOnly: true, WorkspaceReady: true, SandboxSupervisor: true}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/health" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(health)
	}))
	defer server.Close()
	client, err := runnerpkg.NewClient(server.URL, signer)
	if err != nil {
		t.Fatal(err)
	}
	remote, err := NewRemoteWorkerCommandRunner(client)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.CheckDedicatedRunner(context.Background()); err != nil {
		t.Fatalf("healthy Runner rejected: %v", err)
	}
	health.WorkspaceReady = false
	if err := remote.CheckDedicatedRunner(context.Background()); err == nil {
		t.Fatal("Runner with unavailable scratch passed health check")
	}
	health.WorkspaceReady = true
	health.RootFilesystemReadOnly = false
	if err := remote.CheckDedicatedRunner(context.Background()); err == nil {
		t.Fatal("Runner with writable root filesystem passed health check")
	}
	health.RootFilesystemReadOnly = true
	health.ProtocolVersion = runnerpkg.ProtocolVersion - 1
	if err := remote.CheckDedicatedRunner(context.Background()); err == nil || !strings.Contains(err.Error(), "协议版本不匹配") {
		t.Fatalf("incompatible protocol version error = %v", err)
	}
	health.ProtocolVersion = runnerpkg.ProtocolVersion
	health.SandboxSupervisor = false
	if err := remote.CheckDedicatedRunner(context.Background()); err == nil || !strings.Contains(err.Error(), "not a Sandbox Supervisor") {
		t.Fatalf("独立 Runner 通过了蜜罐识别与规避预检: %v", err)
	}
}

func TestIsolatedWorkspaceExcludesLocalFileTools(t *testing.T) {
	excluded := workerDefaultToolExclusions(true)
	for _, tool := range []string{"Bash", "Read", "Write", "Edit", "LS"} {
		if !containsWorkerTool(excluded, tool) {
			t.Fatalf("isolated workspace must exclude local %s tool: %v", tool, excluded)
		}
	}
	for _, tool := range []string{"Read", "Write", "Edit", "LS"} {
		if containsWorkerTool(workerDefaultToolExclusions(false), tool) {
			t.Fatalf("compatibility workspace unexpectedly excludes %s", tool)
		}
	}
}

func containsWorkerTool(tools []string, want string) bool {
	for _, tool := range tools {
		if tool == want {
			return true
		}
	}
	return false
}

func toolNames(tools []actool.CoreTool) []string {
	names := make([]string, 0, len(tools))
	for _, tool := range tools {
		names = append(names, tool.Name())
	}
	return names
}

func TestHardenedHostRunnerStopsTimedOutCommand(t *testing.T) {
	run := WorkerCommandRun{WorkingDir: t.TempDir()}
	input, err := json.Marshal(map[string]any{"command": "sleep 2", "timeout_ms": 20})
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	result, err := runHardenedHostBash(context.Background(), input, &actool.ToolContext{WorkingDir: run.WorkingDir}, run)
	if err != nil {
		t.Fatal(err)
	}
	if !result.IsError || !strings.Contains(result.Flatten(), "timed out") {
		t.Fatalf("timeout result = %+v", result)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("timed out command returned too late: %s", elapsed)
	}
}
