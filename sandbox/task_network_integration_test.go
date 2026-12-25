package sandbox

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vermilion/runner"
)

func TestTaskNetworkRealDockerIsolation(t *testing.T) {
	image := strings.TrimSpace(os.Getenv("ARTEX_TEST_DOCKER_NETWORK_IMAGE"))
	pool := strings.TrimSpace(os.Getenv("ARTEX_TEST_DOCKER_NETWORK_POOL"))
	if image == "" || pool == "" {
		t.Skip("set ARTEX_TEST_DOCKER_NETWORK_IMAGE to a local image and ARTEX_TEST_DOCKER_NETWORK_POOL to an unused private CIDR with room for two /29 networks")
	}
	// 离线环境可能没有 Python 镜像。测试程序只挂载到临时容器，不打包到生产 Runner。
	const fixturePath = "/network-fixture"
	var fixture string
	switch os.Getenv("ARTEX_TEST_DOCKER_NETWORK_RUNTIME") {
	case "", "python":
	case "go":
		fixture = filepath.Join(t.TempDir(), "network-fixture")
		build := exec.CommandContext(t.Context(), "env", "CGO_ENABLED=0", "GOOS=linux",
			"GOTOOLCHAIN=local", "GOPROXY=off", "GONOPROXY=none", "go", "build", "-mod=readonly",
			"-buildvcs=false", "-trimpath", "-o", fixture, "./testdata/tasknetwork")
		if err := build.Run(); err != nil {
			t.Fatalf("无法离线构建网络测试程序: %v", err)
		}
	default:
		t.Fatal("ARTEX_TEST_DOCKER_NETWORK_RUNTIME 仅支持 python 或 go")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	instance := fmt.Sprintf("net-test-%d-%d", os.Getpid(), time.Now().UnixNano())
	docker := systemCommandRunner{}
	run := func(ctx context.Context, args ...string) string {
		t.Helper()
		out, err := docker.Run(ctx, "docker", args...)
		if err != nil {
			t.Fatalf("docker %s: %v: %s", strings.Join(args, " "), err, out)
		}
		return strings.TrimSpace(string(out))
	}
	cleanup := func(action func(context.Context) error) {
		t.Cleanup(func() {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := action(cleanupCtx); err != nil {
				t.Errorf("clean up Docker fixture: %v", err)
			}
		})
	}
	seed := run(ctx, "network", "create", "--internal", "--ipv6=false", instance+"-control")
	if !validDockerID(seed) {
		t.Fatalf("invalid fixture network ID %q", seed)
	}
	cleanup(func(ctx context.Context) error {
		out, err := docker.Run(ctx, "docker", "network", "rm", seed)
		if err != nil {
			return fmt.Errorf("remove control network: %w: %s", err, out)
		}
		return nil
	})
	outsideNetwork := run(ctx, "network", "create", instance+"-outside")
	if !validDockerID(outsideNetwork) {
		t.Fatalf("invalid outside fixture network ID %q", outsideNetwork)
	}
	cleanup(func(ctx context.Context) error {
		out, err := docker.Run(ctx, "docker", "network", "rm", outsideNetwork)
		if err != nil {
			return fmt.Errorf("remove outside network: %w: %s", err, out)
		}
		return nil
	})
	stop := func(ctx context.Context, id string) error {
		out, err := docker.Run(ctx, "docker", "stop", "--time", "1", id)
		if err != nil && !dockerContainerNotFound(out, err) {
			return fmt.Errorf("stop fixture: %w: %s", err, out)
		}
		return nil
	}
	// 与生产 Runner 一样由服务进程直接担任容器主进程。外层 timeout 会多留一个活动进程。
	const serve = `import runpy, signal, sys
signal.signal(signal.SIGALRM, lambda *_: sys.exit(0))
signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
signal.alarm(120)
runpy.run_module("http.server", run_name="__main__")`
	start := func(network, suffix string, taskID int64) string {
		t.Helper()
		name := instance + "-" + suffix
		labels := []string{}
		if taskID > 0 {
			name = fmt.Sprintf("artex-sandbox-%s-%d", instance, taskID)
			labels = []string{"--label", "io.artex.sandbox=worker-runner", "--label", "io.artex.supervisor=" + instance,
				"--label", fmt.Sprintf("io.artex.task-id=%d", taskID)}
		}
		args := []string{"run", "--detach", "--rm", "--pull=never", "--network", network, "--name", name,
			"--user", "65532:65532", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
			"--security-opt", "seccomp=builtin",
			"--pids-limit", "32", "--memory", "64m", "--memory-swap", "64m",
			"--log-driver", "local", "--log-opt", "max-size=10m", "--log-opt", "max-file=3"}
		args = append(args, labels...)
		if fixture != "" {
			args = append(args, "--volume", fixture+":"+fixturePath+":ro,z", "--entrypoint", fixturePath, image, "serve")
		} else {
			args = append(args, "--entrypoint", "python", image, "-B", "-c", serve, "8000", "--directory", "/tmp")
		}
		id := run(ctx, args...)
		if !validDockerID(id) {
			t.Fatalf("invalid fixture container ID %q", id)
		}
		cleanup(func(ctx context.Context) error { return stop(ctx, id) })
		return id
	}
	supervisor := start(seed, "supervisor", 0)
	egress := start(seed, "egress", 0)
	outside := start(outsideNetwork, "outside", 0)
	run(ctx, "network", "connect", outsideNetwork, egress)
	controlIP, err := netip.ParseAddr(run(ctx, "container", "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", supervisor))
	if err != nil {
		t.Fatalf("invalid control network fixture address: %v", err)
	}
	outsideIP, err := netip.ParseAddr(run(ctx, "container", "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", outside))
	if err != nil {
		t.Fatalf("invalid outside network fixture address: %v", err)
	}
	manager, err := newTaskNetworkManager(docker, fakeEgressAdmin{}, instance, pool, supervisor, egress)
	if err != nil {
		t.Fatal(err)
	}
	if manager.pool.Bits() > 28 {
		t.Fatal("fixture pool must fit two task networks")
	}
	createTask := func(taskID int64) (taskNetwork, string, netip.Addr, netip.Addr) {
		t.Helper()
		network, err := manager.create(ctx, taskID)
		if network.Name != "" {
			cleanup(func(ctx context.Context) error { return manager.remove(ctx, network) })
		}
		if err != nil {
			t.Fatal(err)
		}
		sharedIP, err := manager.connect(ctx, network)
		if err != nil {
			t.Fatal(err)
		}
		id := start(network.ID, "", taskID)
		info, exists, err := manager.inspect(ctx, network)
		if err != nil || !exists || len(info.Containers) != 3 {
			t.Fatalf("task %d network: exists=%v members=%d err=%v", taskID, exists, len(info.Containers), err)
		}
		ip, err := netip.ParsePrefix(info.Containers[id].IPv4Address)
		if err != nil || !network.Subnet.Contains(ip.Addr()) {
			t.Fatalf("task %d fixture address: %v", taskID, err)
		}
		return network, id, ip.Addr(), sharedIP
	}
	netA, a, ipA, sharedA := createTask(1)
	netB, b, ipB, sharedB := createTask(2)
	const head = `import errno, http.client, sys
c = http.client.HTTPConnection(sys.argv[1], 8000, timeout=1)
try:
    c.connect()
except OSError as exc:
    unreachable = isinstance(exc, TimeoutError) or exc.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH)
    sys.exit(23 if unreachable else 24)
try:
    c.request("HEAD", "/")
    status = c.getresponse().status
except (OSError, http.client.HTTPException):
    sys.exit(24)
sys.exit(0 if status == 200 else 24)`
	probe := func(id string, ip netip.Addr) ([]byte, error) {
		if fixture != "" {
			return docker.Run(ctx, "docker", "exec", id, fixturePath, "head", ip.String())
		}
		return docker.Run(ctx, "docker", "exec", id, "python", "-B", "-c", head, ip.String())
	}
	waitReachable := func(id string, ip netip.Addr) {
		t.Helper()
		for i := 0; i < 4; i++ {
			if _, err := probe(id, ip); err == nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		out, err := probe(id, ip)
		if err != nil {
			t.Fatalf("HTTP fixture at %s is unreachable: %v: %s", ip, err, out)
		}
	}
	assertIsolated := func(id string, ip netip.Addr) {
		t.Helper()
		out, err := probe(id, ip)
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 23 {
			t.Fatalf("expected connection to %s to be denied: %v: %s", ip, err, out)
		}
	}
	waitReachable(a, ipA)
	waitReachable(b, ipB)
	waitReachable(a, sharedA)
	waitReachable(b, sharedB)
	waitReachable(egress, controlIP)
	waitReachable(egress, outsideIP)
	waitReachable(outside, outsideIP)
	assertIsolated(a, controlIP)
	assertIsolated(b, controlIP)
	assertIsolated(a, ipB)
	assertIsolated(b, ipA)
	assertIsolated(a, outsideIP)
	assertIsolated(b, outsideIP)
	// 隔离检查期间对照服务退出也会导致超时，不能将服务不可用当作隔离证据。
	waitReachable(a, ipA)
	waitReachable(b, ipB)
	waitReachable(egress, controlIP)
	waitReachable(egress, outsideIP)
	for _, id := range []string{a, b} {
		security := run(ctx, "container", "inspect", "--format", "{{.HostConfig.SecurityOpt}}", id)
		if !strings.Contains(security, "seccomp=builtin") {
			t.Fatalf("container security options = %q, missing built-in seccomp profile", security)
		}
		limits := run(ctx, "container", "inspect", "--format", "{{.HostConfig.Memory}}|{{.HostConfig.MemorySwap}}", id)
		if limits != fmt.Sprintf("%d|%d", 64<<20, 64<<20) {
			t.Fatalf("container memory and swap limits = %q, want both at 64 MiB", limits)
		}
		logging := run(ctx, "container", "inspect", "--format", "{{.HostConfig.LogConfig.Type}}|{{index .HostConfig.LogConfig.Config \"max-size\"}}|{{index .HostConfig.LogConfig.Config \"max-file\"}}", id)
		if logging != "local|10m|3" {
			t.Fatalf("container log limits = %q, want local|10m|3", logging)
		}
		if logs := run(ctx, "container", "logs", id); !strings.Contains(logs, "HEAD /") {
			t.Fatalf("container logs are not readable via Docker: %s", logs)
		}
	}
	cfg := testConfig()
	cfg.Instance = instance
	resolver, err := newTestDockerSupervisor(t, cfg, docker)
	if err != nil {
		t.Fatal(err)
	}
	resolver.taskNetworks = manager
	resolver.ownedNetworks[1], resolver.ownedNetworks[2] = netA, netB
	resolver.knownContainers[1], resolver.knownContainers[2] = a, b
	resolver.endpoints[1], resolver.endpoints[2] = "http://"+ipA.String()+":8000", "http://"+ipB.String()+":8000"
	resolver.metrics[1] = &sandboxTaskMetric{metric: runner.SandboxTaskMetric{TaskID: 1, CreatedAt: time.Now()}, containerID: a}
	if err := resolver.Pause(ctx, 1); err != nil {
		t.Fatalf("pause task Runner: %v", err)
	}
	paused, err := resolver.TaskRunnerState(ctx, 1)
	if err != nil || !paused.Exists || !paused.Running || !paused.Paused {
		t.Fatalf("paused task Runner state=%+v err=%v", paused, err)
	}
	profile := runner.DefaultSandboxProfile()
	profile.Revision = 1
	updated, err := resolver.UpdateSandboxProfile(ctx, 1, profile)
	if err != nil || !updated {
		t.Fatalf("update paused task Runner profile: updated=%v err=%v", updated, err)
	}
	limits := run(ctx, "container", "inspect", "--format", "{{.HostConfig.NanoCpus}}|{{.HostConfig.Memory}}|{{.HostConfig.MemorySwap}}|{{.HostConfig.PidsLimit}}", a)
	wantLimits := fmt.Sprintf("%d|%d|%d|%d", int64(1_000_000_000), int64(1<<30), int64(1<<30), int64(256))
	if limits != wantLimits {
		t.Fatalf("paused Runner limits=%q, want %q", limits, wantLimits)
	}
	paused, err = resolver.TaskRunnerState(ctx, 1)
	if err != nil || !paused.Exists || !paused.Running || !paused.Paused {
		t.Fatalf("profile update changed paused Runner state=%+v err=%v", paused, err)
	}
	if err := resolver.Resume(ctx, 1); err != nil {
		t.Fatalf("resume task Runner: %v", err)
	}
	resumed, err := resolver.TaskRunnerState(ctx, 1)
	if err != nil || !resumed.Exists || !resumed.Running || resumed.Paused {
		t.Fatalf("resumed task Runner state=%+v err=%v", resumed, err)
	}
	waitReachable(a, sharedA)
	keys := t.TempDir()
	publicKey := filepath.Join(keys, "public", "runner.pub")
	signer, err := runner.LoadOrCreateSigner(filepath.Join(keys, "private", "runner.key"), publicKey)
	if err != nil {
		t.Fatal(err)
	}
	gateway, err := NewServer(publicKey, resolver)
	if err != nil {
		t.Fatal(err)
	}
	denied := httptest.NewRecorder()
	gateway.ServeHTTP(denied, httptest.NewRequest(http.MethodPost, "/v1/tasks/close", strings.NewReader(`{"capability":"invalid"}`)))
	if denied.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned close status=%d", denied.Code)
	}
	waitReachable(a, sharedA)
	server := httptest.NewServer(gateway)
	t.Cleanup(server.Close)
	client, err := runner.NewClient(server.URL, signer)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.CloseTaskWithCause(ctx, 1, runner.TaskDestructionCauseHoneypotDetected); err != nil {
		t.Fatal(err)
	}
	if out, err := docker.Run(ctx, "docker", "container", "inspect", a); !dockerContainerNotFound(out, err) {
		t.Fatalf("closed task container still exists: %v", err)
	}
	if endpoint, found, err := resolver.Lookup(ctx, 1); err != nil || found || endpoint != "" {
		t.Fatalf("closed task is still routable: found=%v err=%v", found, err)
	}
	if metric := resolver.metrics[1].metric; metric.DestroyedAt == nil || metric.DestructionCause != runner.TaskDestructionCauseHoneypotDetected {
		t.Fatalf("close lost its lifecycle classification: %+v", metric)
	}
	if err := client.CloseTaskWithCause(ctx, 1, runner.TaskDestructionCauseHoneypotDetected); err != nil {
		t.Fatal(err)
	}
	waitReachable(b, sharedB)
	remaining, err := manager.discover(ctx)
	if err != nil || len(remaining) != 1 || remaining[0] != netB {
		t.Fatalf("network cleanup affected the other task: %v, err=%v", remaining, err)
	}
}
