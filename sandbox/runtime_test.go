package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"vermilion/runner"
)

func TestRunnerRuntimeConfig(t *testing.T) {
	for _, value := range []string{"", "runsc", " ", "runsc ", "RUNSC", "runc", "/opt/runsc", "--privileged", "runsc\n"} {
		cfg := testConfig()
		cfg.RunnerRuntime = value
		if err := cfg.validate(); (err == nil) != (value == "" || value == "runsc") {
			t.Errorf("runtime %q validation error = %v", value, err)
		}
	}
}

func TestRunnerRuntimeReady(t *testing.T) {
	cfg := testConfig()
	cfg.RunnerRuntime = "runsc"
	for _, tc := range []struct {
		info string
		ok   bool
	}{
		{`{"runsc":{},"runc":{}}`, true},
		{`{"runc":{}}`, false},
		{`{"runsc":null}`, false},
		{`invalid`, false},
		{"", false},
	} {
		fake := &fakeCommandRunner{run: func(_ string, args ...string) ([]byte, error) {
			switch args[0] {
			case "version", "image":
				return []byte("available"), nil
			case "info":
				if tc.info == "" {
					return nil, errors.New("daemon unavailable")
				}
				return []byte(tc.info), nil
			case "network":
				return []byte("true|isolated|false||192.0.2.0/24,"), nil
			default:
				t.Fatalf("unexpected operation %s", args[0])
				return nil, nil
			}
		}}
		s, err := newTestDockerSupervisor(t, cfg, fake)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Ready(t.Context()); (err == nil) != tc.ok || (err != nil && !strings.Contains(err.Error(), "runsc")) {
			t.Errorf("Ready with %q returned %v", tc.info, err)
		}
	}
}

func TestRunnerRuntimeRequiresDockerConfirmation(t *testing.T) {
	id := strings.Repeat("a", 64)
	cfg := testConfig()
	cfg.RunnerRuntime = "runsc"
	for _, tc := range []struct {
		name, actual string
		failRun      bool
	}{
		{"confirmed", "runsc", false},
		{"unavailable", "", true},
		{"mismatch", "runc", false},
		{"inspect failed", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeCommandRunner{run: func(name string, args ...string) ([]byte, error) {
				if name != "docker" {
					t.Fatal("unexpected executable")
				}
				if args[0] == "run" {
					if tc.failRun {
						return []byte("untrusted daemon output"), errors.New("exit status 125")
					}
					return []byte(id), nil
				}
				if !slices.Equal(args, []string{"container", "inspect", "--format", "{{.HostConfig.Runtime}}", id}) {
					t.Fatal("expected runtime inspection by immutable ID")
				}
				if tc.actual == "" {
					return nil, context.DeadlineExceeded
				}
				return []byte(tc.actual + "\n"), nil
			}}
			s, err := newTestDockerSupervisor(t, cfg, fake)
			if err != nil {
				t.Fatal(err)
			}
			box, err := s.Start(t.Context(), 42)
			if tc.actual == "runsc" {
				if err != nil || box.ContainerID != id || s.knownContainers[42] != id {
					t.Fatalf("confirmed Runner unavailable: %v", err)
				}
			} else {
				if err == nil || !strings.Contains(err.Error(), "runsc") || strings.Contains(err.Error(), "untrusted") {
					t.Fatal("missing or unsafe runtime error")
				}
				if box.ContainerID != "" || s.knownContainers[42] != "" || s.pendingCleanup[42] == "" || s.metrics[42] != nil {
					t.Fatal("unverified Runner published or cleanup forgotten")
				}
				if !tc.failRun && s.expectedOrphans[42] != id {
					t.Fatal("cleanup lost container identity")
				}
			}
			wantCalls := 2
			if tc.failRun {
				wantCalls = 1
			}
			if len(fake.calls) != wantCalls {
				t.Fatalf("unexpected number of Docker calls: %d", len(fake.calls))
			}
			args := fake.calls[0].args
			pos := slices.Index(args, "--runtime")
			if pos < 0 || pos+4 > slices.Index(args, cfg.Image) || !slices.Equal(args[pos:pos+4], []string{"--runtime", "runsc", "--label", "io.artex.runner-runtime=runsc"}) {
				t.Fatal("missing required runtime or creation label")
			}
			base := &DockerSupervisor{cfg: testConfig()}
			if !slices.Equal(slices.Concat(args[:pos], args[pos+4:]), base.startArgs("artex-sandbox-artex-supervisor-42", 42, "")) {
				t.Fatal("runtime changed other Docker arguments")
			}
		})
	}
}

func TestRunnerRuntimeRejectsIncompatiblePausedContainer(t *testing.T) {
	cfg := testConfig()
	cfg.RunnerRuntime = "runsc"
	fake := &fakeCommandRunner{output: []byte("runc")}
	s, err := newTestDockerSupervisor(t, cfg, fake)
	if err != nil {
		t.Fatal(err)
	}
	err = s.adoptPausedTaskRunners(t.Context(), []taskRunnerBinding{{taskID: 42, containerID: strings.Repeat("b", 64)}})
	if err == nil || !strings.Contains(err.Error(), "runsc") || len(fake.calls) != 1 || len(s.knownContainers)+len(s.endpoints)+len(s.egressHolds) != 0 {
		t.Fatal("incompatible paused container was not rejected before adoption")
	}
}

func TestRunnerRuntimeIgnoresRequestOverrides(t *testing.T) {
	for _, configured := range []string{"", "runsc"} {
		cfg := testConfig()
		cfg.RunnerRuntime = configured
		requested := "runsc"
		if configured != "" {
			requested = "runc"
		}
		fake := &fakeCommandRunner{run: func(_ string, args ...string) ([]byte, error) {
			if args[0] == "container" {
				return nil, errors.New("no such container")
			}
			return nil, errors.New("stop before creation")
		}}
		s, err := newTestDockerSupervisor(t, cfg, fake)
		if err != nil {
			t.Fatal(err)
		}
		signer, gateway := newSandboxServer(t, s)
		capability, err := signer.IssueCommand(42, 9, runner.CommandRequest{Command: "true"}, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		body, err := json.Marshal(map[string]any{
			"capability": capability, "command": "true", "runtime": requested, "runner_runtime": requested,
			"sandbox": map[string]string{"runtime": requested},
		})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/v1/commands", bytes.NewReader(body))
		req.Header.Set("X-Artex-Runner-Runtime", requested)
		resp := httptest.NewRecorder()
		gateway.ServeHTTP(resp, req)
		if resp.Code != http.StatusBadGateway || len(fake.calls) != 2 || fake.calls[1].args[0] != "run" {
			t.Fatalf("expected one synthetic creation attempt, got HTTP %d", resp.Code)
		}
		args := fake.calls[1].args
		if slices.Contains(args, requested) || slices.Contains(args, "--runtime") != (configured != "") {
			t.Fatal("request changed deployment runtime")
		}
	}
}
