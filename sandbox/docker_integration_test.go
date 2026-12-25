package sandbox

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"vermilion/runner"
)

// 实际容器禁用网络。仅将控制请求的应答交给本机接收端，冻结和解冻仍走 Docker。
type offlineFreezeResolver struct {
	*DockerSupervisor
	receiver string
}

type failFirstStateRead struct {
	commandRunner
	after  string
	armed  atomic.Bool
	failed atomic.Bool
}

func (d *failFirstStateRead) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if d.after != "" && len(args) == 3 && args[0] == "container" && args[1] == d.after {
		out, err := d.commandRunner.Run(ctx, name, args...)
		d.armed.Store(err == nil)
		return out, err
	}
	if len(args) == 5 && args[1] == "inspect" && args[3] == `{{.State.Running}}|{{.State.Paused}}` &&
		(d.after == "" || d.armed.Load()) && d.failed.CompareAndSwap(false, true) {
		return nil, context.DeadlineExceeded
	}
	return d.commandRunner.Run(ctx, name, args...)
}

func (r offlineFreezeResolver) Lookup(ctx context.Context, taskID int64) (string, bool, error) {
	if taskID != 42 || ctx.Err() != nil {
		return "", false, ctx.Err()
	}
	return r.receiver, true, nil
}

func TestDockerSupervisorVerifiesRealFreeze(t *testing.T) {
	image := strings.TrimSpace(os.Getenv("ARTEX_TEST_DOCKER_IMAGE"))
	if image == "" {
		t.Skip("ARTEX_TEST_DOCKER_IMAGE is not set")
	}
	t.Run("idle", func(t *testing.T) { checkIdleFreeze(t, image) })
	t.Run("residual", func(t *testing.T) { checkFrozenChild(t, image) })
	t.Run("lost_ack", func(t *testing.T) { checkLostControlAck(t, image) })
}

func checkLostControlAck(t *testing.T, image string) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	s, _ := startOfflineFreezeFixture(t, ctx, image, "sleep", "60")
	docker := s.command
	for _, tc := range []struct {
		action string
		apply  func(context.Context, int64) error
		paused bool
	}{
		{"pause", s.Pause, true},
		{"unpause", s.Resume, false},
	} {
		// 保留真实控制操作，只让操作后第一次状态读取失败。
		fault := &failFirstStateRead{commandRunner: docker, after: tc.action}
		s.command = fault
		err := tc.apply(ctx, 42)
		s.command = docker
		if !fault.failed.Load() || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("%s 未报告状态确认失败，err=%v", tc.action, err)
		}
		state, err := s.TaskRunnerState(ctx, 42)
		if err != nil || !state.Exists || !state.Running || state.Paused != tc.paused {
			t.Fatalf("%s 后实际容器状态不符，err=%v", tc.action, err)
		}
		sample, err := s.SandboxMetrics(ctx)
		if err != nil || sample.ActiveRunners != 1 || len(sample.Tasks) != 1 ||
			sample.Tasks[0].PauseUnconfirmed || sample.Tasks[0].Paused != state.Paused {
			t.Fatalf("%s 后采样未恢复实际状态，err=%v", tc.action, err)
		}
	}
}

func startOfflineFreezeFixture(t *testing.T, ctx context.Context, image, entrypoint string, command ...string) (*DockerSupervisor, string) {
	t.Helper()
	cfg := testConfig()
	cfg.Instance = fmt.Sprintf("freeze-%d-%d", os.Getpid(), time.Now().UnixNano())
	docker := systemCommandRunner{}
	supervisor, err := newTestDockerSupervisor(t, cfg, docker)
	if err != nil {
		t.Fatal(err)
	}
	name, err := supervisor.sandboxName(42)
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"run", "--detach", "--rm", "--pull=never", "--network", "none", "--pids-limit", "32",
		"--read-only", "--cap-drop=ALL", "--security-opt", "no-new-privileges", "--user", "65534:65534",
		"--name", name, "--label", "io.artex.sandbox=worker-runner", "--label", "io.artex.supervisor=" + cfg.Instance,
		"--label", "io.artex.task-id=42", "--entrypoint", entrypoint, image}
	out, err := docker.Run(ctx, "docker", append(args, command...)...)
	if err != nil {
		t.Fatalf("创建无网络测试容器失败: %v", err)
	}
	id := strings.TrimSpace(string(out))
	if !validDockerID(id) {
		t.Fatal("测试容器 ID 无效")
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if output, err := docker.Run(cleanup, "docker", "stop", "--timeout", "1", id); err != nil && !dockerContainerNotFound(output, err) {
			t.Errorf("结束测试容器失败: %v", err)
		}
	})
	supervisor.metrics[42] = &sandboxTaskMetric{containerID: id, metric: runner.SandboxTaskMetric{TaskID: 42, CreatedAt: time.Now()}}
	return supervisor, id
}

func checkFrozenChild(t *testing.T, image string) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	// 子进程仅向本容器日志输出标记，能观察恢复被拒绝前是否已经短暂运行。
	supervisor, id := startOfflineFreezeFixture(t, ctx, image, "sh", "-c",
		`(i=0; while [ "$i" -lt 3000 ]; do echo tick; sleep 0.01; i=$((i+1)); done) & wait`)
	ticks := func() []time.Time {
		t.Helper()
		out, err := supervisor.command.Run(ctx, "docker", "logs", "--timestamps", id)
		if err != nil {
			t.Fatal(err)
		}
		var stamps []time.Time
		for _, line := range strings.Split(string(out), "\n") {
			if stamp, ok := strings.CutSuffix(line, " tick"); ok {
				at, err := time.Parse(time.RFC3339Nano, stamp)
				if err != nil {
					t.Fatal(err)
				}
				stamps = append(stamps, at)
			}
		}
		return stamps
	}
	for len(ticks()) == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if err := supervisor.Pause(ctx, 42); err != nil {
		t.Fatal(err)
	}
	before := len(ticks())
	var forwarded atomic.Bool
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		forwarded.Store(true)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer backend.Close()
	supervisor.knownContainers[42] = id
	supervisor.endpoints[42] = backend.URL
	signer, gateway := newSandboxServer(t, offlineFreezeResolver{DockerSupervisor: supervisor, receiver: backend.URL})
	response := httptest.NewRecorder()
	gateway.ServeHTTP(response, lifecycleRequest(t, ctx, signer, false))
	after := ticks()
	if len(after) > before {
		t.Errorf("恢复请求期间旧进程新增 %d 条标记，首尾间隔 %s", len(after)-before, after[len(after)-1].Sub(after[before]))
	}
	if response.Code != http.StatusConflict || forwarded.Load() {
		t.Errorf("存在残留进程时应在解冻前拒绝恢复，状态码 %d，已转发 %t", response.Code, forwarded.Load())
	}
	state, err := supervisor.TaskRunnerState(ctx, 42)
	if err != nil || !state.Exists || !state.Running || !state.Paused {
		t.Fatalf("原容器未保持冻结，状态 %+v，错误 %v", state, err)
	}
}

func checkIdleFreeze(t *testing.T, image string) {
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	supervisor, id := startOfflineFreezeFixture(t, ctx, image, "sleep", "60")
	cfg, docker := supervisor.cfg, supervisor.command
	name, err := supervisor.sandboxName(42)
	if err != nil {
		t.Fatal(err)
	}
	if err := supervisor.Pause(ctx, 42); err != nil {
		t.Fatal(err)
	}
	check := func(wantPaused bool) {
		t.Helper()
		metrics, err := supervisor.SandboxMetrics(ctx)
		if err != nil || len(metrics.Tasks) != 1 || metrics.Tasks[0].PauseUnconfirmed || metrics.Tasks[0].Paused != wantPaused {
			t.Fatalf("冻结状态应为 %t，采样结果 %+v，错误 %v", wantPaused, metrics, err)
		}
	}
	check(true)
	// 无网络容器能提供真实冻结状态，但不能作为带网络的旧任务恢复。
	inspection, err := docker.Run(ctx, "docker", "container", "inspect", "--format", runnerBindingFormat, name)
	if err != nil || !strings.HasPrefix(strings.TrimSpace(string(inspection)), id+"|worker-runner|"+cfg.Instance+"|42|true|true|none|") {
		t.Fatalf("重启复查无法确认测试容器的身份和冻结状态: %v", err)
	}
	if err := supervisor.verifyPausedRunners(ctx, []taskRunnerBinding{{taskID: 42, containerID: id}}); err == nil {
		t.Fatal("不应接受缺少任务网络的旧容器")
	}
	// 本机接收端只负责在 Docker 已解冻后取消请求，容器始终无网络且只运行 sleep。
	requestCtx, disconnect := context.WithCancel(ctx)
	defer disconnect()
	var sawRunning atomic.Bool
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		state, err := supervisor.TaskRunnerState(ctx, 42)
		sawRunning.Store(err == nil && state.Exists && state.Running && !state.Paused)
		disconnect()
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer backend.Close()
	supervisor.knownContainers[42] = id
	supervisor.endpoints[42] = backend.URL
	if got, found, err := supervisor.Lookup(ctx, 42); err == nil || found || got != "" {
		t.Fatal("真实容器未连接任务网络，不能将本机接收端当成容器地址")
	}
	signer, gateway := newSandboxServer(t, offlineFreezeResolver{DockerSupervisor: supervisor, receiver: backend.URL})
	response := httptest.NewRecorder()
	gateway.ServeHTTP(response, lifecycleRequest(t, requestCtx, signer, false))
	if response.Code < 400 || !sawRunning.Load() {
		t.Fatalf("未能复现解除冻结后断开请求的场景，状态码 %d", response.Code)
	}
	state, err := supervisor.TaskRunnerState(ctx, 42)
	if err != nil || !state.Exists || !state.Running || !state.Paused {
		t.Fatalf("请求中断后实际容器未重新冻结: state=%+v err=%v", state, err)
	}
	check(true)
	// 模拟 Docker 实际状态与 Supervisor 上一次成功操作的记录不一致。
	if _, err := docker.Run(ctx, "docker", "container", "unpause", id); err != nil {
		t.Fatal(err)
	}
	check(false)
	// 首次状态读取超时时仍应重新核对归属并冻结，不能把没有 Runner 确认的暂停报为成功。
	fault := &failFirstStateRead{commandRunner: docker}
	supervisor.command = fault
	response = httptest.NewRecorder()
	gateway.ServeHTTP(response, lifecycleRequest(t, ctx, signer, true))
	if !fault.failed.Load() || response.Code != http.StatusBadGateway {
		t.Fatalf("首次状态读取超时后应明确报告控制失败，状态码 %d", response.Code)
	}
	check(true)
}

func TestDockerSupervisorDiscoversRealOrphan(t *testing.T) {
	image := strings.TrimSpace(os.Getenv("ARTEX_TEST_DOCKER_IMAGE"))
	if image == "" {
		t.Skip("ARTEX_TEST_DOCKER_IMAGE is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	cfg := testConfig()
	cfg.Instance = fmt.Sprintf("integration-%d-%d", os.Getpid(), time.Now().UnixNano())
	supervisor, err := newTestDockerSupervisor(t, cfg, systemCommandRunner{})
	if err != nil {
		t.Fatal(err)
	}
	name, err := supervisor.sandboxName(42)
	if err != nil {
		t.Fatal(err)
	}
	output, err := exec.CommandContext(ctx, "docker", "run", "--detach", "--rm", "--pull=never", "--network", "none",
		"--name", name, "--label", "io.artex.sandbox=worker-runner", "--label", "io.artex.supervisor="+cfg.Instance,
		"--label", "io.artex.task-id=42", "--entrypoint", "sleep", image, "20").CombinedOutput()
	if err != nil {
		t.Fatalf("start temporary container: %v: %s", err, output)
	}
	id := strings.TrimSpace(string(output))
	if err := supervisor.DiscoverOrphanedRunners(ctx); err != nil {
		t.Fatal(err)
	}
	if supervisor.expectedOrphans[42] != id || supervisor.pendingCleanup[42] == "" {
		t.Fatalf("real orphan was not discovered: expected=%q", supervisor.expectedOrphans[42])
	}
	if _, err := supervisor.Ensure(ctx, 42); err == nil {
		t.Fatal("orphan must not be reused")
	}
	if output, err := exec.CommandContext(ctx, "docker", "wait", id).CombinedOutput(); err != nil || strings.TrimSpace(string(output)) != "0" {
		t.Fatalf("temporary container exit: %v: %s", err, output)
	}
	if err := supervisor.RetryPendingCleanup(ctx); err != nil {
		t.Fatal(err)
	}
	if len(supervisor.pendingCleanup) != 0 || len(supervisor.expectedOrphans) != 0 {
		t.Fatalf("cleanup state remains: %#v", supervisor.pendingCleanup)
	}
}
