package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	runnerpkg "github.com/wpsec/ARTEX-local/runner"
)

func TestPersistAndApplySandboxProfileDiscoversPausedRunnerAfterRestart(t *testing.T) {
	profile := runnerpkg.SandboxProfile{
		Revision: 2, CPUCores: 2, MemoryGiB: 2, PIDs: 512,
		ArtifactTotalGiB: 3, ArtifactMaxFiles: 300,
	}
	remote, applied := newSandboxProfileApplyTestRunner(t, http.StatusOK, []runnerpkg.SandboxTaskMetric{
		{TaskID: 42, Paused: true},
	})
	if len(remote.profiles) != 0 {
		t.Fatal("test must start without the process-local Runner list")
	}

	persisted := false
	result, err := remote.PersistAndApplySandboxProfile(context.Background(), profile, func() error {
		persisted = true
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !persisted {
		t.Fatal("sandbox profile was not persisted")
	}
	if result.DiscoveryError != "" {
		t.Fatalf("unexpected Runner discovery error: %q", result.DiscoveryError)
	}
	if len(result.Applied) != 1 || result.Applied[0] != 42 {
		t.Fatalf("applied Runner ids = %v, want [42]", result.Applied)
	}
	if len(result.Pending) != 0 || len(result.Failed) != 0 {
		t.Fatalf("unexpected profile apply results: %+v", result)
	}
	if got := applied[42]; got != profile {
		t.Fatalf("profile applied to paused Runner = %+v, want %+v", got, profile)
	}
}

func TestPersistAndApplySandboxProfileReportsRunnerDiscoveryFailure(t *testing.T) {
	profile := runnerpkg.SandboxProfile{
		Revision: 3, CPUCores: 2, MemoryGiB: 2, PIDs: 512,
		ArtifactTotalGiB: 3, ArtifactMaxFiles: 300,
	}
	remote, applied := newSandboxProfileApplyTestRunner(t, http.StatusServiceUnavailable, nil)
	remote.profiles = map[int64]runnerpkg.SandboxProfile{77: runnerpkg.DefaultSandboxProfile()}

	result, err := remote.PersistAndApplySandboxProfile(context.Background(), profile, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if result.DiscoveryError == "" {
		t.Fatal("missing Runner list failure must be visible to the settings UI")
	}
	if len(result.Applied) != 1 || result.Applied[0] != 77 {
		t.Fatalf("known Runner was not updated after discovery failure: %+v", result)
	}
	if got := applied[77]; got != profile {
		t.Fatalf("profile applied to known Runner = %+v, want %+v", got, profile)
	}
}

func newSandboxProfileApplyTestRunner(t *testing.T, metricsStatus int, tasks []runnerpkg.SandboxTaskMetric) (*RemoteWorkerCommandRunner, map[int64]runnerpkg.SandboxProfile) {
	t.Helper()

	base := t.TempDir()
	publicKeyPath := filepath.Join(base, "public", "runner.pub")
	signer, err := runnerpkg.LoadOrCreateSigner(filepath.Join(base, "private", "runner.key"), publicKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := runnerpkg.LoadVerifier(publicKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	updated := make(map[int64]runnerpkg.SandboxProfile)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/metrics":
			if metricsStatus != http.StatusOK {
				w.WriteHeader(metricsStatus)
				return
			}
			if err := json.NewEncoder(w).Encode(runnerpkg.SandboxMetrics{Tasks: tasks}); err != nil {
				t.Errorf("encode sandbox metrics: %v", err)
			}
		case r.Method == http.MethodPost && r.URL.Path == "/v1/tasks/profile":
			var request struct {
				Capability string `json:"capability"`
			}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				http.Error(w, "invalid capability request", http.StatusBadRequest)
				return
			}
			capability, err := verifier.Verify(request.Capability)
			if err != nil || capability.Operation != runnerpkg.OperationUpdateSandboxProfile || capability.Sandbox == nil {
				http.Error(w, "invalid sandbox profile capability", http.StatusForbidden)
				return
			}
			updated[capability.TaskID] = *capability.Sandbox
			if err := json.NewEncoder(w).Encode(map[string]bool{"applied": true}); err != nil {
				t.Errorf("encode sandbox profile response: %v", err)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	client, err := runnerpkg.NewClient(server.URL, signer)
	if err != nil {
		t.Fatal(err)
	}
	remote, err := NewRemoteWorkerCommandRunner(client)
	if err != nil {
		t.Fatal(err)
	}
	return remote, updated
}

func TestPersistAndApplySandboxProfileSkipsDestroyedRunnerFromMetrics(t *testing.T) {
	profile := runnerpkg.SandboxProfile{
		Revision: 4, CPUCores: 1, MemoryGiB: 1, PIDs: 256,
		ArtifactTotalGiB: 2, ArtifactMaxFiles: 256,
	}
	destroyedAt := time.Now()
	remote, applied := newSandboxProfileApplyTestRunner(t, http.StatusOK, []runnerpkg.SandboxTaskMetric{
		{TaskID: 42, Paused: true},
		{TaskID: 43, DestroyedAt: &destroyedAt},
	})
	remote.profiles = map[int64]runnerpkg.SandboxProfile{43: runnerpkg.DefaultSandboxProfile()}

	result, err := remote.PersistAndApplySandboxProfile(context.Background(), profile, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Applied) != 1 || result.Applied[0] != 42 {
		t.Fatalf("applied Runner ids = %v, want only live Runner [42]", result.Applied)
	}
	if _, exists := applied[43]; exists {
		t.Fatalf("profile was applied to destroyed Runner: %+v", applied[43])
	}
}
