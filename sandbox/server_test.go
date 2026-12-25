package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"vermilion/runner"
)

type fakeResolver struct {
	endpoint string
	ensure   []int64
	lookup   []int64
	stopped  []int64
	causes   []string
	readyErr error
	metrics  runner.SandboxMetrics
}

func (f *fakeResolver) Ensure(_ context.Context, taskID int64) (string, error) {
	f.ensure = append(f.ensure, taskID)
	return f.endpoint, nil
}

func (f *fakeResolver) Lookup(_ context.Context, taskID int64) (string, bool, error) {
	f.lookup = append(f.lookup, taskID)
	return f.endpoint, f.endpoint != "", nil
}

func (f *fakeResolver) Stop(_ context.Context, taskID int64, cause string) error {
	f.stopped = append(f.stopped, taskID)
	f.causes = append(f.causes, cause)
	return nil
}

func (f *fakeResolver) Ready(context.Context) error { return f.readyErr }

func (f *fakeResolver) SandboxMetrics(context.Context) (runner.SandboxMetrics, error) {
	return f.metrics, nil
}

type lifecycleResolver struct {
	*fakeResolver
	state  taskRunnerContainerState
	events *[]string
}

func (f *lifecycleResolver) Pause(_ context.Context, taskID int64) error {
	*f.events = append(*f.events, "docker-pause")
	f.state.Paused = true
	return nil
}

func (f *lifecycleResolver) Resume(_ context.Context, taskID int64) error {
	*f.events = append(*f.events, "docker-resume")
	f.state.Paused = false
	return nil
}

func (f *lifecycleResolver) TaskRunnerState(_ context.Context, _ int64) (taskRunnerContainerState, error) {
	return f.state, nil
}

type profileResolver struct {
	*fakeResolver
	profile      runner.SandboxProfile
	updateTaskID int64
	updateCount  int
	updateErr    error
}

func (f *profileResolver) EnsureWithProfile(_ context.Context, taskID int64, profile runner.SandboxProfile) (string, error) {
	f.ensure = append(f.ensure, taskID)
	f.profile = profile
	return f.endpoint, nil
}

func (f *profileResolver) UpdateSandboxProfile(_ context.Context, taskID int64, profile runner.SandboxProfile) (bool, error) {
	f.updateTaskID = taskID
	f.updateCount++
	f.profile = profile
	return f.updateErr == nil, f.updateErr
}

func newSandboxServer(t *testing.T, resolver TaskRunnerResolver) (*runner.Signer, *Server) {
	t.Helper()
	base := t.TempDir()
	signer, err := runner.LoadOrCreateSigner(filepath.Join(base, "control", "private.key"), filepath.Join(base, "public", "runner.pub"))
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewServer(filepath.Join(base, "public", "runner.pub"), resolver)
	if err != nil {
		t.Fatal(err)
	}
	return signer, server
}

func TestSandboxServerPassesVerifiedProfileToRunnerResolver(t *testing.T) {
	resolver := &profileResolver{fakeResolver: &fakeResolver{endpoint: "http://runner.invalid"}}
	_, gateway := newSandboxServer(t, resolver)
	profile := runner.DefaultSandboxProfile()
	profile.CPUCores = 2
	profile.MemoryGiB = 4
	profile.PIDs = 512
	endpoint, err := gateway.ensureRunner(context.Background(), runner.Capability{TaskID: 42, Sandbox: &profile})
	if err != nil {
		t.Fatal(err)
	}
	if endpoint != resolver.endpoint || len(resolver.ensure) != 1 || resolver.ensure[0] != 42 || resolver.profile != profile {
		t.Fatalf("resolver endpoint=%q task=%v profile=%+v", endpoint, resolver.ensure, resolver.profile)
	}
}

func TestSandboxServerAppliesOnlySignedSandboxProfile(t *testing.T) {
	resolver := &profileResolver{fakeResolver: &fakeResolver{endpoint: "http://runner.invalid"}}
	signer, gateway := newSandboxServer(t, resolver)
	profile := runner.DefaultSandboxProfile()
	profile.Revision = 12
	profile.MemoryGiB = 3
	capability, err := signer.IssueSandboxProfile(42, profile, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]string{"capability": capability})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/v1/tasks/profile", bytes.NewReader(body))
	response := httptest.NewRecorder()
	gateway.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.String() != "{\"applied\":true}\n" {
		t.Fatalf("signed profile update status=%d body=%q", response.Code, response.Body.String())
	}
	if resolver.updateCount != 1 || resolver.updateTaskID != 42 || resolver.profile != profile {
		t.Fatalf("profile update task=%d count=%d profile=%+v", resolver.updateTaskID, resolver.updateCount, resolver.profile)
	}

	request = httptest.NewRequest(http.MethodPost, "/v1/tasks/profile", bytes.NewReader([]byte(`{"capability":"invalid"}`)))
	response = httptest.NewRecorder()
	gateway.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || resolver.updateCount != 1 {
		t.Fatalf("unsigned update status=%d updateCount=%d", response.Code, resolver.updateCount)
	}
}

func TestSandboxServerForwardsOnlyVerifiedTaskCommand(t *testing.T) {
	var forwarded []byte
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/commands" {
			t.Fatalf("backend path = %q", r.URL.Path)
		}
		var err error
		forwarded, err = readRequestBody(r)
		if err != nil {
			t.Fatal(err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"exit_code":0,"output":"ok"}`))
	}))
	t.Cleanup(backend.Close)
	resolver := &fakeResolver{endpoint: backend.URL}
	signer, gateway := newSandboxServer(t, resolver)
	capability, err := signer.IssueCommand(42, 9, runner.CommandRequest{Command: "printf ok"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(runner.CommandRequest{Capability: capability, Command: "printf ok"})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/commands", bytes.NewReader(body))
	result := httptest.NewRecorder()
	gateway.ServeHTTP(result, req)
	if result.Code != http.StatusOK || string(result.Body.Bytes()) != `{"exit_code":0,"output":"ok"}` {
		t.Fatalf("gateway response = %d %s", result.Code, result.Body.String())
	}
	if len(resolver.ensure) != 1 || resolver.ensure[0] != 42 {
		t.Fatalf("Ensure calls = %#v", resolver.ensure)
	}
	if !bytes.Equal(forwarded, body) {
		t.Fatalf("forwarded request differs from signed request\n got: %s\nwant: %s", forwarded, body)
	}
}

func TestSandboxServerStreamsVerifiedArtifact(t *testing.T) {
	payload := bytes.Repeat([]byte{0, 0xff, 0x41}, 128*1024)
	resolver := &fakeResolver{endpoint: "http://runner.invalid"}
	signer, gateway := newSandboxServer(t, resolver)
	gateway.http = &http.Client{Transport: artifactResponseTransport(func(request *http.Request) (*http.Response, error) {
		if request.URL.Path != "/v1/artifacts" {
			return nil, fmt.Errorf("backend path = %q", request.URL.Path)
		}
		return &http.Response{
			StatusCode:    http.StatusOK,
			Header:        http.Header{"Content-Type": {"application/octet-stream"}, "Content-Disposition": {`attachment; filename="evidence.img"`}},
			Body:          io.NopCloser(bytes.NewReader(payload)),
			ContentLength: int64(len(payload)),
			Request:       request,
		}, nil
	})}
	request := runner.ArtifactRequest{Path: "evidence.img"}
	capability, err := signer.IssueArtifact(42, 9, request, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	request.Capability = capability
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	result := httptest.NewRecorder()
	gateway.ServeHTTP(result, httptest.NewRequest(http.MethodPost, "/v1/artifacts", bytes.NewReader(body)))
	if result.Code != http.StatusOK {
		t.Fatalf("gateway response = %d %s", result.Code, result.Body.String())
	}
	if !bytes.Equal(result.Body.Bytes(), payload) {
		t.Fatalf("forwarded artifact length=%d, want %d", result.Body.Len(), len(payload))
	}
	if result.Header().Get("Content-Disposition") == "" || len(resolver.ensure) != 1 || resolver.ensure[0] != 42 {
		t.Fatalf("artifact metadata or task routing missing: headers=%v ensure=%v", result.Header(), resolver.ensure)
	}
}

type artifactResponseTransport func(*http.Request) (*http.Response, error)

func (transport artifactResponseTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

func TestSandboxServerForwardsOnlyVerifiedTaskHTTP(t *testing.T) {
	var forwarded []byte
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/http" {
			t.Fatalf("backend path = %q", r.URL.Path)
		}
		var err error
		forwarded, err = readRequestBody(r)
		if err != nil {
			t.Fatal(err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":200,"body":"ok"}`))
	}))
	t.Cleanup(backend.Close)
	resolver := &fakeResolver{endpoint: backend.URL}
	signer, gateway := newSandboxServer(t, resolver)
	request := runner.HTTPRequest{Method: http.MethodGet, URL: "https://example.invalid/"}
	capability, err := signer.IssueHTTP(42, 9, request, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	request.Capability = capability
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	gateway.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/v1/http", bytes.NewReader(body)))
	if recorder.Code != http.StatusOK {
		t.Fatalf("gateway status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if len(forwarded) == 0 || resolver.ensure[0] != 42 {
		t.Fatalf("forwarded=%q ensure=%v", forwarded, resolver.ensure)
	}
}

func TestSandboxServerForwardsOnlyVerifiedTaskTCPProbe(t *testing.T) {
	var forwarded []byte
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/probe" {
			t.Fatalf("backend path = %q", r.URL.Path)
		}
		var err error
		forwarded, err = readRequestBody(r)
		if err != nil {
			t.Fatal(err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"kind":"banner","data":"K1BPTkcNCg==","is_error":false}`))
	}))
	t.Cleanup(backend.Close)
	resolver := &fakeResolver{endpoint: backend.URL}
	signer, gateway := newSandboxServer(t, resolver)
	request := runner.ProbeRequest{
		EgressCapability: "bound-egress-capability", Host: "service.example.test", Port: 6379,
		ApplicationProtocol: "redis", Kind: "auto", TimeoutMS: 3000,
	}
	capability, err := signer.IssueProbe(42, 9, request, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	request.Capability = capability
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	gateway.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/v1/probe", bytes.NewReader(body)))
	if recorder.Code != http.StatusOK || !bytes.Contains(recorder.Body.Bytes(), []byte(`"kind":"banner"`)) {
		t.Fatalf("gateway response=%d %s", recorder.Code, recorder.Body.String())
	}
	if !bytes.Equal(forwarded, body) || len(resolver.ensure) != 1 || resolver.ensure[0] != 42 {
		t.Fatalf("forwarded request mismatch or wrong task runner: forwarded=%q want=%q ensure=%v", forwarded, body, resolver.ensure)
	}
}

func TestSandboxGatewayIsCompatibleWithRunnerClient(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/commands" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"exit_code":0,"output":"gateway-ok"}`))
	}))
	t.Cleanup(backend.Close)
	resolver := &fakeResolver{endpoint: backend.URL}
	signer, gateway := newSandboxServer(t, resolver)
	gatewayHTTP := httptest.NewServer(gateway)
	t.Cleanup(gatewayHTTP.Close)
	client, err := runner.NewClient(gatewayHTTP.URL, signer)
	if err != nil {
		t.Fatal(err)
	}
	result, err := client.Execute(context.Background(), 42, 9, "printf gateway-ok", 1000)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 0 || result.Output != "gateway-ok" {
		t.Fatalf("Runner client result = %#v", result)
	}
	if len(resolver.ensure) != 1 || resolver.ensure[0] != 42 {
		t.Fatalf("Ensure calls = %#v", resolver.ensure)
	}
}

func TestSandboxGatewayFreezesAfterRunnerDrainAndUnfreezesBeforeRunnerResume(t *testing.T) {
	var events []string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/tasks/pause":
			events = append(events, "runner-pause")
		case runner.ResumeFrozenTaskPath:
			events = append(events, "runner-resume")
		default:
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(backend.Close)
	resolver := &lifecycleResolver{
		fakeResolver: &fakeResolver{endpoint: backend.URL},
		state:        taskRunnerContainerState{Exists: true, Running: true},
		events:       &events,
	}
	signer, gateway := newSandboxServer(t, resolver)
	gatewayHTTP := httptest.NewServer(gateway)
	t.Cleanup(gatewayHTTP.Close)
	client, err := runner.NewClient(gatewayHTTP.URL, signer)
	if err != nil {
		t.Fatal(err)
	}

	if err := client.PauseTask(context.Background(), 42); err != nil {
		t.Fatal(err)
	}
	if want := []string{"runner-pause", "docker-pause"}; !reflect.DeepEqual(events, want) {
		t.Fatalf("pause order = %#v, want %#v", events, want)
	}
	if err := client.PauseTask(context.Background(), 42); err != nil {
		t.Fatalf("repeated pause was not idempotent: %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("repeated pause contacted an already frozen Runner: %#v", events)
	}
	if err := client.ResumeTask(context.Background(), 42); err != nil {
		t.Fatal(err)
	}
	if want := []string{"runner-pause", "docker-pause", "docker-resume", "runner-resume"}; !reflect.DeepEqual(events, want) {
		t.Fatalf("resume order = %#v, want %#v", events, want)
	}
}

func TestSandboxGatewayKeepsContainerPausedWhenRunnerLifecycleControlFails(t *testing.T) {
	var events []string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/tasks/pause" && r.URL.Path != runner.ResumeFrozenTaskPath {
			http.NotFound(w, r)
			return
		}
		events = append(events, r.URL.Path)
		http.Error(w, "runner unavailable", http.StatusServiceUnavailable)
	}))
	t.Cleanup(backend.Close)
	resolver := &lifecycleResolver{
		fakeResolver: &fakeResolver{endpoint: backend.URL},
		state:        taskRunnerContainerState{Exists: true, Running: true},
		events:       &events,
	}
	signer, gateway := newSandboxServer(t, resolver)
	gatewayHTTP := httptest.NewServer(gateway)
	t.Cleanup(gatewayHTTP.Close)
	client, err := runner.NewClient(gatewayHTTP.URL, signer)
	if err != nil {
		t.Fatal(err)
	}

	if err := client.PauseTask(context.Background(), 42); err == nil {
		t.Fatal("Runner pause failure was hidden")
	}
	if !resolver.state.Paused {
		t.Fatal("Supervisor left the task container running after Runner pause failed")
	}
	if err := client.ResumeTask(context.Background(), 42); err == nil {
		t.Fatal("Runner resume failure was hidden")
	}
	if !resolver.state.Paused {
		t.Fatal("Supervisor did not refreeze the container after Runner resume failed")
	}
	if want := []string{"/v1/tasks/pause", "docker-pause", "docker-resume", runner.ResumeFrozenTaskPath, "docker-pause"}; !reflect.DeepEqual(events, want) {
		t.Fatalf("lifecycle order = %#v, want %#v", events, want)
	}
}

func TestSandboxGatewayForwardsLargeRunnerHTTPResponse(t *testing.T) {
	evidenceBody := bytes.Repeat([]byte("evidence"), maxRunnerRequestBytes/len("evidence")+1)
	want := runner.HTTPResponse{
		Status: 200,
		Body:   string(evidenceBody),
		HoneypotEvidence: &runner.HoneypotEvidence{
			Status: 200,
			Body:   evidenceBody,
		},
	}
	responseBody, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(responseBody)
	}))
	t.Cleanup(backend.Close)
	resolver := &fakeResolver{endpoint: backend.URL}
	signer, gateway := newSandboxServer(t, resolver)
	gatewayHTTP := httptest.NewServer(gateway)
	t.Cleanup(gatewayHTTP.Close)
	client, err := runner.NewClient(gatewayHTTP.URL, signer)
	if err != nil {
		t.Fatal(err)
	}

	got, err := client.HTTP(context.Background(), 42, 9, runner.HTTPRequest{
		Method: http.MethodGet,
		URL:    "http://example.invalid/",
	})
	if err != nil {
		t.Fatalf("Runner HTTP response was truncated by the Sandbox gateway: %v", err)
	}
	if got.HoneypotEvidence == nil {
		t.Fatal("Runner HTTP response lost honeypot evidence")
	}
	if got.Body != want.Body || !bytes.Equal(got.HoneypotEvidence.Body, evidenceBody) {
		t.Fatalf("Runner HTTP response was truncated: body_len=%d evidence_len=%d", len(got.Body), len(got.HoneypotEvidence.Body))
	}
}

func TestSandboxServerRejectsInvalidOrMismatchedCapability(t *testing.T) {
	resolver := &fakeResolver{endpoint: "http://127.0.0.1:1"}
	_, gateway := newSandboxServer(t, resolver)
	for _, body := range [][]byte{
		[]byte(`{"capability":"not-a-capability","command":"printf no"}`),
		[]byte(`{"capability":"","command":"printf no"}`),
	} {
		result := httptest.NewRecorder()
		gateway.ServeHTTP(result, httptest.NewRequest(http.MethodPost, "/v1/commands", bytes.NewReader(body)))
		if result.Code != http.StatusUnauthorized {
			t.Fatalf("invalid capability status = %d", result.Code)
		}
	}
	if len(resolver.ensure) != 0 {
		t.Fatalf("invalid request reached resolver: %#v", resolver.ensure)
	}
}

func TestSandboxServerClosesOnlyVerifiedTaskSandbox(t *testing.T) {
	resolver := &fakeResolver{}
	signer, gateway := newSandboxServer(t, resolver)
	capability, err := signer.IssueTaskClose(42, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]string{"capability": capability})
	if err != nil {
		t.Fatal(err)
	}
	result := httptest.NewRecorder()
	gateway.ServeHTTP(result, httptest.NewRequest(http.MethodPost, "/v1/tasks/close", bytes.NewReader(body)))
	if result.Code != http.StatusNoContent {
		t.Fatalf("close status = %d: %s", result.Code, result.Body.String())
	}
	if len(resolver.stopped) != 1 || resolver.stopped[0] != 42 || resolver.causes[0] != runner.TaskDestructionCauseClosed {
		t.Fatalf("Stop calls = %#v causes=%#v", resolver.stopped, resolver.causes)
	}
}

func TestSandboxServerMetricsExposeOnlyClassifiedLifecycleData(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	resolver := &fakeResolver{metrics: runner.SandboxMetrics{
		CollectedAt:   now,
		ActiveRunners: 1,
		Tasks: []runner.SandboxTaskMetric{{
			TaskID: 42, CreatedAt: now.Add(-time.Minute), CreationMillis: 80,
			RuntimeSeconds: 60, CPUPercentPeak: 3.5, MemoryBytesPeak: 16 << 20,
		}},
	}}
	_, gateway := newSandboxServer(t, resolver)
	result := httptest.NewRecorder()
	gateway.ServeHTTP(result, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if result.Code != http.StatusOK {
		t.Fatalf("metrics status = %d: %s", result.Code, result.Body.String())
	}
	var metrics runner.SandboxMetrics
	if err := json.NewDecoder(result.Body).Decode(&metrics); err != nil {
		t.Fatal(err)
	}
	if metrics.ActiveRunners != 1 || len(metrics.Tasks) != 1 || metrics.Tasks[0].TaskID != 42 {
		t.Fatalf("metrics = %#v", metrics)
	}
}

func TestSandboxServerHealthReflectsSupervisorReadiness(t *testing.T) {
	resolver := &fakeResolver{}
	_, gateway := newSandboxServer(t, resolver)
	result := httptest.NewRecorder()
	gateway.ServeHTTP(result, httptest.NewRequest(http.MethodGet, "/health", nil))
	var healthy runner.HealthResponse
	if err := json.NewDecoder(result.Body).Decode(&healthy); err != nil {
		t.Fatal(err)
	}
	if !healthy.Ready || healthy.ProtocolVersion != runner.ProtocolVersion || !healthy.NonRootRequired || !healthy.ReadOnlyRootRequired || !healthy.SandboxSupervisor {
		t.Fatalf("healthy response = %#v", healthy)
	}
}
