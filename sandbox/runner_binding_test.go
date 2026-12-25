package sandbox

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"vermilion/runner"
)

func newSharedRunnerCache(t *testing.T) (*DockerSupervisor, *recordingEgressAdmin, map[string]string) {
	t.Helper()
	inspections := make(map[string]string)
	docker := &fakeCommandRunner{run: func(_ string, args ...string) ([]byte, error) {
		if len(args) < 5 || args[0] != "container" || args[1] != "inspect" || args[3] != runnerBindingFormat {
			return nil, errors.New("复核只能查询容器归属")
		}
		var rows []string
		for _, name := range args[4:] {
			row, ok := inspections[name]
			if !ok {
				return nil, errors.New("模拟容器缺失")
			}
			rows = append(rows, row)
		}
		return []byte(strings.Join(rows, "\n")), nil
	}}
	gateway := &recordingEgressAdmin{}
	s, err := newDockerSupervisorWithEgress(testConfig(), docker, gateway)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{42, 43} {
		name, err := s.sandboxName(id)
		if err != nil {
			t.Fatal(err)
		}
		ip := fmt.Sprintf("192.0.2.%d", id-30)
		s.knownContainers[id] = fmt.Sprintf("%064x", id)
		s.endpoints[id] = "http://" + ip + ":" + runnerPort
		row, err := renderRunnerInspection(id, s.knownContainers[id], false, s.cfg.Network, strings.Repeat("a", 64), ip)
		if err != nil {
			t.Fatal(err)
		}
		inspections[name] = string(row)
	}
	return s, gateway, inspections
}

func TestDockerSupervisorCachedBindingIsolatesFailedTask(t *testing.T) {
	s, gateway, inspections := newSharedRunnerCache(t)
	if err := s.ReconcileEgressRegistrations(t.Context()); err != nil || len(gateway.registered) != 2 {
		t.Fatalf("正常批次应恢复两个任务的出口登记: %v", err)
	}
	if len(s.command.(*fakeCommandRunner).calls) != 1 {
		t.Fatal("正常批次应只查询一次 Docker")
	}
	name, err := s.sandboxName(42)
	if err != nil {
		t.Fatal(err)
	}
	delete(inspections, name)
	if err := s.ReconcileEgressRegistrations(t.Context()); err == nil {
		t.Fatal("应明确报告缺失的容器")
	}
	if len(gateway.registered) != 3 || gateway.registered[2].taskID != 43 ||
		len(gateway.closed) != 1 || gateway.closed[0] != 42 || gateway.clearCount != 0 {
		t.Fatal("复查应保留正常任务的出口，只撤销失效任务")
	}
}

type occupiedAddressGateway struct{ *recordingEgressAdmin }

func (g occupiedAddressGateway) Register(ctx context.Context, taskID int64, ip string) error {
	if len(g.closed) == 0 {
		return errors.New("模拟地址仍绑定在旧任务")
	}
	return g.recordingEgressAdmin.Register(ctx, taskID, ip)
}

func TestDockerSupervisorCachedBindingRevokesBeforeReassigning(t *testing.T) {
	s, gateway, inspections := newSharedRunnerCache(t)
	s.egress = occupiedAddressGateway{gateway}
	docker := s.command.(*fakeCommandRunner)
	inspect := docker.run
	docker.run = func(name string, args ...string) ([]byte, error) {
		// 固定失效任务在第二位，确保按任务逐个先查后登记时能复现冲突。
		if len(args) == 6 {
			delete(inspections, args[5])
		}
		return inspect(name, args...)
	}
	if err := s.ReconcileEgressRegistrations(t.Context()); err == nil {
		t.Fatal("必须报告失效任务")
	}
	if len(gateway.closed) != 1 || len(gateway.registered) != 1 || gateway.registered[0].taskID == gateway.closed[0] {
		t.Fatal("应先撤销失效任务的登记，再处理仍通过核验的任务")
	}
}

func TestDockerSupervisorRejectsStaleCachedBinding(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*taskRunnerDockerFixture)
	}{
		{"missing", func(f *taskRunnerDockerFixture) { f.runnerID = "" }},
		{"replacement", func(f *taskRunnerDockerFixture) { f.runnerID = strings.Repeat("9", 64) }},
		{"other_task", func(f *taskRunnerDockerFixture) { f.taskID++ }},
		{"changed_ip", func(f *taskRunnerDockerFixture) { f.runnerIP = "192.0.2.43" }},
		{"changed_network", func(f *taskRunnerDockerFixture) { f.network.info.ID = strings.Repeat("8", 64) }},
		{"unavailable", func(f *taskRunnerDockerFixture) { f.runnerStateUnavailable = true }},
	} {
		for _, action := range []string{"ensure", "profile", "lookup", "reconcile"} {
			t.Run(tc.name+"/"+action, func(t *testing.T) {
				s, f, gateway := newTaskRunnerFixture(t)
				if _, err := s.Ensure(t.Context(), 42); err != nil {
					t.Fatal(err)
				}
				originalID := f.runnerID
				tc.change(f)
				observedID := f.runnerID
				var endpoint string
				var found bool
				var err error
				switch action {
				case "ensure":
					endpoint, err = s.Ensure(t.Context(), 42)
				case "profile":
					endpoint, err = s.EnsureWithProfile(t.Context(), 42, runner.DefaultSandboxProfile())
				case "lookup":
					endpoint, found, err = s.Lookup(t.Context(), 42)
				case "reconcile":
					err = s.ReconcileEgressRegistrations(t.Context())
				}
				if err == nil || found || endpoint != "" || len(gateway.registered) != 1 {
					t.Error("无法确认归属时仍返回缓存地址或重新登记出口")
				}
				if len(gateway.closed) != 1 || gateway.closed[0] != 42 {
					t.Errorf("应只撤销原任务的出口，实际 %v", gateway.closed)
				}
				if f.runnerID != observedID || s.knownContainers[42] != originalID || f.network.info == nil || len(s.pendingCleanup) != 0 {
					t.Error("缓存不匹配不得替换、删除或调度清理未知容器")
				}
			})
		}
	}
}

func TestDockerSupervisorCachedBindingRecheckedAfterTransientFailure(t *testing.T) {
	s, f, gateway := newTaskRunnerFixture(t)
	want, err := s.Ensure(t.Context(), 42)
	if err != nil {
		t.Fatal(err)
	}
	f.runnerStateUnavailable = true
	gateway.err = errors.New("模拟出口撤销失败")
	if got, found, err := s.Lookup(t.Context(), 42); !errors.Is(err, gateway.err) || found || got != "" {
		t.Fatalf("撤销失败时应保留错误并拒绝返回地址，实际 %v", err)
	}
	f.runnerStateUnavailable = false
	gateway.err = nil
	if got, err := s.Ensure(t.Context(), 42); err != nil || got != want || len(gateway.registered) != 2 {
		t.Fatalf("重新核实原容器后应能复用，错误 %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, found, err := s.Lookup(ctx, 42); !errors.Is(err, context.Canceled) || found || got != "" || len(gateway.closed) != 0 {
		t.Fatal("调用方取消不应返回地址或撤销其他请求正在使用的有效登记")
	}
}
