package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"vermilion/runner"
)

type taskRunnerDockerFixture struct {
	network                *taskNetworkDockerFixture
	runnerID               string
	runnerName             string
	runnerIP               string
	taskID                 int64
	runnerArgs             []string
	runnerPaused           bool
	runnerStateUnavailable bool
	extraMember            bool
}

func (f *taskRunnerDockerFixture) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	switch args[0] {
	case "network":
		if len(args) >= 4 && args[1] == "inspect" && args[3] == sandboxNetworkIsolationFormat {
			if f.network.info == nil {
				return nil, errors.New("network missing")
			}
			return []byte("true|isolated|false|<no value>|" + f.network.info.IPAM.Config[0].Subnet + ","), nil
		}
		if len(args) >= 5 && args[1] == "disconnect" && args[2] == "--force" {
			return f.network.Run(ctx, name, "network", "disconnect", args[3], args[4])
		}
		return f.network.Run(ctx, name, args...)
	case "container":
		if args[3] == taskNetworkComponentFormat {
			switch args[4] {
			case "supervisor-container":
				return []byte(f.network.supervisor + "|true|sandbox-supervisor|artex-supervisor"), nil
			case "egress-container":
				return []byte(f.network.egress + "|true|sandbox-egress|artex-supervisor"), nil
			default:
				return nil, errors.New("unknown component")
			}
		}
		if f.runnerID == "" {
			return []byte("No such container"), errors.New("not found")
		}
		if args[3] == runnerBindingFormat {
			if f.runnerStateUnavailable || f.network.info == nil || args[4] != f.runnerName {
				return nil, errors.New("Docker state unavailable")
			}
			return renderRunnerInspection(f.taskID, f.runnerID, f.runnerPaused, f.network.info.Name, f.network.info.ID, f.runnerIP)
		}
		if args[3] == taskContainerOwnershipFormat {
			if args[4] != f.runnerName {
				return []byte("No such container"), errors.New("not found")
			}
			return []byte(fmt.Sprintf("%s|worker-runner|artex-supervisor|%d", f.runnerID, f.taskID)), nil
		}
		if args[3] == `{{.State.Running}}|{{.State.Paused}}` {
			if f.runnerStateUnavailable {
				return nil, errors.New("Docker state unavailable")
			}
			return []byte(fmt.Sprintf("true|%t", f.runnerPaused)), nil
		}
		return []byte(f.runnerIP), nil
	case "run":
		if f.network.info == nil {
			return nil, errors.New("network missing")
		}
		f.runnerArgs = append([]string(nil), args...)
		f.runnerID = strings.Repeat("f", 64)
		f.runnerName = "artex-sandbox-artex-supervisor-42"
		f.taskID = 42
		prefix, err := netip.ParsePrefix(f.network.info.IPAM.Config[0].Subnet)
		if err != nil {
			return nil, err
		}
		f.runnerIP = prefix.Addr().Next().Next().Next().Next().String()
		f.network.info.Containers[f.runnerID] = struct {
			IPv4Address string `json:"IPv4Address"`
		}{IPv4Address: f.runnerIP + "/29"}
		if f.extraMember {
			f.network.info.Containers[strings.Repeat("d", 64)] = struct {
				IPv4Address string `json:"IPv4Address"`
			}{IPv4Address: prefix.Addr().Next().String() + "/29"}
		}
		return []byte(f.runnerID), nil
	case "ps":
		if f.runnerID == "" {
			return nil, nil
		}
		if strings.Contains(args[4], ".State") {
			state := "running"
			if f.runnerPaused {
				state = "paused"
			}
			return []byte(fmt.Sprintf("%s|%s|%d\n", f.runnerID, state, f.taskID)), nil
		}
		return []byte(fmt.Sprintf("%s|%d\n", f.runnerID, f.taskID)), nil
	case "rm":
		if f.runnerID == "" || args[2] != f.runnerID {
			return nil, errors.New("runner ID mismatch")
		}
		delete(f.network.info.Containers, f.runnerID)
		f.runnerID = ""
		return nil, nil
	default:
		return nil, fmt.Errorf("unexpected command: %v", args)
	}
}

type taskRunnerHealthTransport struct{}

func (taskRunnerHealthTransport) RoundTrip(_ *http.Request) (*http.Response, error) {
	body, err := json.Marshal(runner.HealthResponse{ProtocolVersion: runner.ProtocolVersion, Ready: true, NonRootRequired: true,
		ReadOnlyRootRequired: true, RootFilesystemReadOnly: true, WorkspaceReady: true})
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(body))), Header: make(http.Header)}, nil
}

func newTaskRunnerFixture(t *testing.T) (*DockerSupervisor, *taskRunnerDockerFixture, *recordingEgressAdmin) {
	t.Helper()
	network := &taskNetworkDockerFixture{supervisor: strings.Repeat("b", 64), egress: strings.Repeat("c", 64)}
	f := &taskRunnerDockerFixture{network: network}
	egress := &recordingEgressAdmin{}
	cfg := testConfig()
	cfg.EgressSocksProxyURL = "socks5h://egress:8796"
	s, err := newDockerSupervisorWithEgress(cfg, f, egress)
	if err != nil {
		t.Fatal(err)
	}
	m, err := newTaskNetworkManager(f, egress, cfg.Instance, "10.128.0.0/16", network.supervisor, network.egress)
	if err != nil {
		t.Fatal(err)
	}
	s.taskNetworks = m
	s.http = &http.Client{Transport: taskRunnerHealthTransport{}}
	return s, f, egress
}

func TestTaskNetworkReadyChecksDockerVersion(t *testing.T) {
	for _, tc := range []struct {
		version string
		ready   bool
	}{
		{version: "27.5.1", ready: false},
		{version: "unknown", ready: false},
		{version: "28.0.0", ready: true},
		{version: "29.6.2", ready: true},
	} {
		t.Run(tc.version, func(t *testing.T) {
			s, _, _ := newTaskRunnerFixture(t)
			s.command = &fakeCommandRunner{run: func(_ string, args ...string) ([]byte, error) {
				if args[0] == "version" {
					return []byte(tc.version), nil
				}
				return []byte("available"), nil
			}}
			err := s.Ready(context.Background())
			if (err == nil) != tc.ready {
				t.Fatalf("Ready() = %v, want ready=%v", err, tc.ready)
			}
		})
	}
}

func TestTaskNetworkSupervisorCreatesAndCleansRunner(t *testing.T) {
	s, f, egress := newTaskRunnerFixture(t)
	endpoint, err := s.Ensure(context.Background(), 42)
	if err != nil || endpoint != "http://"+f.runnerIP+":8790" {
		t.Fatalf("Ensure endpoint=%q err=%v", endpoint, err)
	}
	args := strings.Join(f.runnerArgs, " ")
	if !strings.Contains(args, "--network artex-tasknet-artex-supervisor-42") || !strings.Contains(args, "-runner-proxy http://10.128.1.74:8080") ||
		!strings.Contains(args, "-runner-socks-proxy socks5h://10.128.1.74:8796") {
		t.Fatalf("Runner is not bound to its task network and egress: %s", args)
	}
	if len(egress.registered) != 1 || egress.registered[0].ip != f.runnerIP {
		t.Fatalf("unexpected egress registrations: %#v", egress.registered)
	}
	if err := s.Stop(context.Background(), 42, runner.TaskDestructionCauseClosed); err != nil {
		t.Fatal(err)
	}
	if len(egress.closed) != 1 || egress.closed[0] != 42 {
		t.Fatalf("task egress cleanup = %v, want task 42 closed", egress.closed)
	}
	if f.runnerID != "" || f.network.info != nil || len(s.ownedNetworks) != 0 {
		t.Fatal("Runner or task network remains after Stop")
	}
}

func TestTaskNetworkSupervisorReconcilesAfterRestart(t *testing.T) {
	s, f, egress := newTaskRunnerFixture(t)
	if _, err := s.Ensure(context.Background(), 42); err != nil {
		t.Fatal(err)
	}
	restarted, err := newDockerSupervisorWithEgress(testConfig(), f, egress)
	if err != nil {
		t.Fatal(err)
	}
	restarted.taskNetworks = s.taskNetworks
	if err := restarted.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.runnerID != "" || f.network.info != nil || egress.clearCount != 1 {
		t.Fatal("restart reconciliation left resources or registrations")
	}
}

func TestTaskNetworkSupervisorPreservesPausedRunnerAcrossRestart(t *testing.T) {
	s, f, egress := newTaskRunnerFixture(t)
	endpoint, err := s.Ensure(context.Background(), 42)
	if err != nil {
		t.Fatal(err)
	}
	f.runnerPaused = true
	if err := s.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.runnerID == "" || f.network.info == nil {
		t.Fatal("Supervisor shutdown removed the frozen Runner or its task network")
	}

	delete(f.network.info.Containers, f.network.supervisor)
	f.network.supervisor = strings.Repeat("e", 64)
	restarted, err := newDockerSupervisorWithEgress(testConfig(), f, egress)
	if err != nil {
		t.Fatal(err)
	}
	restarted.taskNetworks, err = newTaskNetworkManager(f, egress, testConfig().Instance, "10.128.0.0/16", f.network.supervisor, f.network.egress)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	gotEndpoint, found, err := restarted.Lookup(context.Background(), 42)
	if err != nil || !found || gotEndpoint != endpoint {
		t.Fatalf("recovered endpoint=%q found=%t err=%v", gotEndpoint, found, err)
	}
	state, err := restarted.TaskRunnerState(context.Background(), 42)
	if err != nil || !state.Exists || !state.Running || !state.Paused {
		t.Fatalf("recovered Runner state=%+v err=%v", state, err)
	}
	if len(f.network.info.Containers) != 3 {
		t.Fatalf("recovered task network members = %d, want 3", len(f.network.info.Containers))
	}
	if _, ok := f.network.info.Containers[f.network.supervisor]; !ok {
		t.Fatal("new Supervisor was not attached to the retained task network")
	}
	if len(egress.registered) != 1 || len(egress.suspended) != 1 || egress.suspended[0].taskID != 42 || egress.suspended[0].ip != f.runnerIP {
		t.Fatalf("frozen egress identity was not reserved: %#v", egress.suspended)
	}
}

func TestTaskNetworkSupervisorRemovesUnverifiedPausedRunner(t *testing.T) {
	s, f, egress := newTaskRunnerFixture(t)
	if _, err := s.Ensure(context.Background(), 42); err != nil {
		t.Fatal(err)
	}
	f.runnerPaused = true
	f.runnerStateUnavailable = true
	restarted, err := newDockerSupervisorWithEgress(testConfig(), f, egress)
	if err != nil {
		t.Fatal(err)
	}
	restarted.taskNetworks = s.taskNetworks
	if err := restarted.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.runnerID != "" || f.network.info != nil || len(restarted.ownedNetworks) != 0 {
		t.Fatal("unverified paused Runner or its task network remains after reconciliation")
	}
}

func TestTaskNetworkSupervisorRetriesPartialNetworkCleanup(t *testing.T) {
	s, f, _ := newTaskRunnerFixture(t)
	f.network.failMember = f.network.egress
	if _, err := s.Ensure(context.Background(), 42); err == nil {
		t.Fatal("partial network creation was accepted")
	}
	if s.pendingCleanup[42] == "" || f.network.info == nil {
		t.Fatal("partial network was not scheduled for cleanup")
	}
	f.network.failMember = ""
	if err := s.RetryPendingCleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.network.info != nil || s.pendingCleanup[42] != "" {
		t.Fatal("partial network remains after retry")
	}
}

func TestTaskNetworkSupervisorRejectsUnexpectedMember(t *testing.T) {
	s, f, egress := newTaskRunnerFixture(t)
	f.extraMember = true
	if _, err := s.Ensure(context.Background(), 42); err == nil || !strings.Contains(err.Error(), "unexpected member") {
		t.Fatalf("unexpected network member was accepted: %v", err)
	}
	if len(egress.registered) != 0 || s.pendingCleanup[42] == "" || f.network.info == nil {
		t.Fatal("unexpected member was registered or its network was removed")
	}
}

func TestTaskNetworkSupervisorInitializesFromOwnedComponents(t *testing.T) {
	_, f, egress := newTaskRunnerFixture(t)
	cfg := testConfig()
	cfg.TaskNetworkPool = "10.128.0.0/16"
	cfg.SupervisorContainer = "supervisor-container"
	cfg.EgressContainer = "egress-container"
	s, err := newDockerSupervisorWithEgress(cfg, f, egress)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Ensure(context.Background(), 42); err == nil || !strings.Contains(err.Error(), "not initialized") {
		t.Fatalf("uninitialized network manager: %v", err)
	}
	if err := s.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s.taskNetworks == nil || s.taskNetworks.supervisorID != f.network.supervisor || s.taskNetworks.egressID != f.network.egress {
		t.Fatal("component identities were not bound to task network manager")
	}
}

func TestTaskNetworkSupervisorDiscoversDelayedNetwork(t *testing.T) {
	s, f, _ := newTaskRunnerFixture(t)
	f.network.uncertain = true
	if _, err := s.taskNetworks.create(context.Background(), 42); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("fixture did not create delayed network: %v", err)
	}
	if err := s.DiscoverOrphanedRunners(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s.pendingCleanup[42] == "" || s.ownedNetworks[42].ID == "" {
		t.Fatal("delayed network was not scheduled for cleanup")
	}
	if err := s.RetryPendingCleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.network.info != nil || s.pendingCleanup[42] != "" {
		t.Fatal("delayed network remains after cleanup")
	}
}

func TestTaskNetworkSupervisorDoesNotReapActiveNetwork(t *testing.T) {
	s, f, _ := newTaskRunnerFixture(t)
	if _, err := s.Ensure(context.Background(), 42); err != nil {
		t.Fatal(err)
	}
	if err := s.DiscoverOrphanedRunners(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s.pendingCleanup[42] != "" || f.runnerID == "" || f.network.info == nil {
		t.Fatal("active task network was scheduled for cleanup")
	}
}

func TestTaskNetworkSupervisorRejectsRunnerReplacementOnStop(t *testing.T) {
	s, f, egress := newTaskRunnerFixture(t)
	if _, err := s.Ensure(context.Background(), 42); err != nil {
		t.Fatal(err)
	}
	f.runnerID = strings.Repeat("d", 64)
	if err := s.Stop(context.Background(), 42, runner.TaskDestructionCauseClosed); err == nil || !strings.Contains(err.Error(), "ID changed") {
		t.Fatalf("replacement was not rejected: %v", err)
	}
	if len(egress.closed) != 0 || f.network.info == nil || s.pendingCleanup[42] == "" {
		t.Fatal("replacement changed registrations or network")
	}
}
