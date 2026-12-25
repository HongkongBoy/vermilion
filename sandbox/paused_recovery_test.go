package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"text/template"
)

func renderRunnerInspection(taskID int64, id string, paused bool, network, networkID, ip string) ([]byte, error) {
	format, err := template.New("inspect").Option("missingkey=error").Parse(runnerBindingFormat)
	if err != nil {
		return nil, err
	}
	var output bytes.Buffer
	err = format.Execute(&output, map[string]any{
		"Id": id,
		"Config": map[string]any{"Labels": map[string]string{
			"io.artex.sandbox": "worker-runner", "io.artex.supervisor": testConfig().Instance,
			"io.artex.task-id": strconv.FormatInt(taskID, 10),
		}},
		"State": map[string]bool{"Running": true, "Paused": paused},
		"NetworkSettings": map[string]any{"Networks": map[string]any{
			network: map[string]string{"NetworkID": networkID, "IPAddress": ip},
		}},
	})
	return output.Bytes(), err
}

type recoveryGateway struct {
	*recordingEgressAdmin
	afterRegister func(int64) error
	revokeErr     error
	timeoutTask   int64
}

func (g *recoveryGateway) SetRegistrationPaused(ctx context.Context, taskID int64, ip, holdID string, paused bool) error {
	if err := g.recordingEgressAdmin.SetRegistrationPaused(ctx, taskID, ip, holdID, paused); err != nil {
		return err
	}
	return g.afterRegister(taskID)
}

func (g *recoveryGateway) UnregisterAndClose(ctx context.Context, taskID int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, ok := ctx.Deadline(); !ok {
		return errors.New("缺少撤销时限")
	}
	if err := g.recordingEgressAdmin.UnregisterAndClose(ctx, taskID); err != nil {
		return err
	}
	if taskID == g.timeoutTask {
		<-ctx.Done()
		return ctx.Err()
	}
	if taskID == 42 {
		return g.revokeErr
	}
	return nil
}

func pausedRecoveryBatch(t *testing.T) ([]taskRunnerBinding, []string) {
	t.Helper()
	var runners []taskRunnerBinding
	var rows []string
	for _, taskID := range []int64{42, 43, 44} {
		containerID := fmt.Sprintf("%064x", taskID)
		ip := "192.0.2." + strconv.FormatInt(taskID, 10)
		row, err := renderRunnerInspection(taskID, containerID, true, testConfig().Network, strings.Repeat("e", 64), ip)
		if err != nil {
			t.Fatal(err)
		}
		runners = append(runners, taskRunnerBinding{taskID: taskID, containerID: containerID, endpoint: "http://" + ip + ":" + runnerPort})
		rows = append(rows, string(row))
	}
	return runners, rows
}

func TestDockerSupervisorAdoptionChecksBatchBeforeRegistration(t *testing.T) {
	runners, rows := pausedRecoveryBatch(t)
	for name, batch := range map[string][]string{
		"missing":         rows[:2],
		"duplicate":       {rows[0], rows[0], rows[2]},
		"extra_network":   {rows[0], rows[1] + "|extra|additional|address", rows[2]},
		"valid_reordered": {rows[2], rows[0], rows[1]},
	} {
		t.Run(name, func(t *testing.T) {
			gateway := &recordingEgressAdmin{}
			docker := &fakeCommandRunner{output: []byte(strings.Join(batch, "\n"))}
			s, err := newDockerSupervisorWithEgress(testConfig(), docker, gateway)
			if err != nil {
				t.Fatal(err)
			}
			err = s.adoptPausedTaskRunners(t.Context(), runners)
			if name == "valid_reordered" {
				if err != nil || len(s.endpoints) != len(runners) || len(gateway.suspended) != len(runners) || len(gateway.registered) != 0 {
					t.Fatalf("完整批次应按容器身份恢复，错误 %v", err)
				}
				return
			}
			if err == nil || len(gateway.registered)+len(gateway.suspended) != 0 || len(s.endpoints) != 0 {
				t.Fatal("无效批次不应登记出口或发布任务")
			}
		})
	}
}

func TestDockerSupervisorAdoptionRollsBackAttemptedRegistrations(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	lostReply := errors.New("模拟网关登记后应答丢失")
	revokeErr := errors.New("模拟单个任务撤销失败")
	gateway := &recoveryGateway{recordingEgressAdmin: &recordingEgressAdmin{}, revokeErr: revokeErr}
	gateway.afterRegister = func(taskID int64) error {
		if taskID == 43 {
			cancel()
			return lostReply
		}
		return nil
	}
	runners, rows := pausedRecoveryBatch(t)
	docker := &fakeCommandRunner{output: []byte(strings.Join(rows, "\n"))}
	s, err := newDockerSupervisorWithEgress(testConfig(), docker, gateway)
	if err != nil {
		t.Fatal(err)
	}
	err = s.adoptPausedTaskRunners(ctx, runners)
	if !errors.Is(err, lostReply) || !errors.Is(err, revokeErr) {
		t.Errorf("应同时保留登记和撤销失败原因，实际 %v", err)
	}
	if len(gateway.registered) != 0 || len(gateway.suspended) != 2 || len(gateway.closed) != 2 || gateway.closed[0] != 42 || gateway.closed[1] != 43 || gateway.clearCount != 0 {
		t.Errorf("只能撤销本轮已尝试的两个任务，包括应答丢失的任务，实际 %v", gateway.closed)
	}
	if len(s.metrics)+len(s.endpoints)+len(s.knownContainers) != 0 {
		t.Fatal("恢复失败后不应发布任务状态")
	}
}

func TestDockerSupervisorAdoptionReservesTimeForOtherRevocations(t *testing.T) {
	runners, _ := pausedRecoveryBatch(t)
	gateway := &recoveryGateway{recordingEgressAdmin: &recordingEgressAdmin{}, timeoutTask: 42}
	s := &DockerSupervisor{egress: gateway}
	err := s.rollbackPausedRegistrations(t.Context(), runners, context.Canceled)
	if !errors.Is(err, context.Canceled) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("应保留启动取消与撤销超时两个原因: %v", err)
	}
	if len(gateway.closed) != len(runners) {
		t.Fatalf("首个撤销超时后没有为其余任务保留时间，实际尝试 %v", gateway.closed)
	}
}

func TestTaskNetworkSupervisorRejectsMissingRunnerBeforeCleanup(t *testing.T) {
	s, f, egress := newTaskRunnerFixture(t)
	if _, err := s.Ensure(t.Context(), 42); err != nil {
		t.Fatal(err)
	}
	f.runnerName = "unrelated"
	restarted, err := newDockerSupervisorWithEgress(testConfig(), f, egress)
	if err != nil {
		t.Fatal(err)
	}
	restarted.taskNetworks = s.taskNetworks
	if err := restarted.Reconcile(t.Context()); err == nil || egress.clearCount != 0 || f.network.info == nil || f.runnerID == "" {
		t.Fatal("列表与按名称复查的结果冲突时，应在清理出口、网络和容器之前终止")
	}
}

func TestTaskNetworkSupervisorRechecksPausedRunnerBeforeAdoption(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*taskRunnerDockerFixture)
	}{
		{"unfrozen", func(f *taskRunnerDockerFixture) { f.runnerPaused = false }},
		{"state_unavailable", func(f *taskRunnerDockerFixture) { f.runnerStateUnavailable = true }},
		{"replaced", func(f *taskRunnerDockerFixture) { f.runnerID = strings.Repeat("a", 64) }},
		{"other_task", func(f *taskRunnerDockerFixture) { f.taskID++ }},
		{"address_changed", func(f *taskRunnerDockerFixture) { f.runnerIP = "192.0.2.44" }},
		{"network_replaced", func(f *taskRunnerDockerFixture) { f.network.info.ID = strings.Repeat("9", 64) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, f, egress := newTaskRunnerFixture(t)
			if _, err := s.Ensure(t.Context(), 42); err != nil {
				t.Fatal(err)
			}
			f.runnerPaused = true
			gateway := &recoveryGateway{recordingEgressAdmin: egress, afterRegister: func(int64) error {
				tc.change(f)
				return nil
			}}
			restarted, err := newDockerSupervisorWithEgress(testConfig(), f, gateway)
			if err != nil {
				t.Fatal(err)
			}
			restarted.taskNetworks = s.taskNetworks
			if err := restarted.Reconcile(t.Context()); err == nil {
				t.Error("容器状态或归属已改变，不能确认恢复成功")
			}
			if len(egress.closed) != 1 || egress.closed[0] != 42 {
				t.Errorf("恢复失败时应撤销本次出口登记，实际 %v", egress.closed)
			}
			if len(restarted.ownedNetworks)+len(restarted.knownContainers)+len(restarted.endpoints)+len(restarted.metrics) != 0 {
				t.Error("恢复失败后不能发布容器或网络归属")
			}
			if f.runnerID == "" || f.network.info == nil {
				t.Error("状态变化后不能按旧记录直接删除容器或网络")
			}
		})
	}
}
