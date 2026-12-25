package sandbox

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"vermilion/runner"
)

type delayedBindingDocker struct {
	rows      map[string]string
	started   chan struct{}
	release   chan struct{}
	first     atomic.Bool
	paused    bool
	failFirst bool
	failLater bool
	delayTop  bool
}

func (d *delayedBindingDocker) Run(ctx context.Context, _ string, args ...string) ([]byte, error) {
	if len(args) >= 5 && args[1] == "inspect" {
		switch args[3] {
		case runnerBindingFormat:
			var rows []string
			for _, name := range args[4:] {
				rows = append(rows, d.rows[name])
			}
			// 首次检查在返回前挂起，模拟 Docker 迟到的旧结果。
			if d.first.CompareAndSwap(false, true) {
				close(d.started)
				select {
				case <-d.release:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				if d.failFirst {
					return nil, errors.New("首次检查失败")
				}
			} else if d.failLater {
				return nil, errors.New("后续检查失败")
			}
			return []byte(strings.Join(rows, "\n")), nil
		case taskContainerOwnershipFormat:
			fields := strings.SplitN(d.rows[args[4]], "|", 5)
			if len(fields) < 4 {
				return nil, errors.New("无容器归属记录")
			}
			return []byte(strings.Join(fields[:4], "|")), nil
		case frozenProcessFormat:
			id, _, _ := strings.Cut(d.rows[args[4]], "|")
			return fmt.Appendf(nil, "%s|true|%t|567", id, d.paused), nil
		case `{{.State.Running}}|{{.State.Paused}}`:
			return fmt.Appendf(nil, "true|%t", d.paused), nil
		}
	}
	if len(args) == 5 && args[1] == "top" {
		if d.delayTop {
			close(d.started)
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-d.release:
			}
		}
		return []byte("PID STAT\n567 Ssl\n"), nil
	}
	if len(args) == 3 && args[0] == "container" && (args[1] == "pause" || args[1] == "unpause") {
		d.paused = args[1] == "pause"
		return nil, nil
	}
	if len(args) == 3 && args[0] == "rm" && args[1] == "--force" {
		return nil, nil
	}
	return nil, errors.New("出现预期外的 Docker 操作")
}

func newDelayedBindingCache(t *testing.T) (*DockerSupervisor, *recordingEgressAdmin, *delayedBindingDocker) {
	t.Helper()
	s, gateway, rows := newSharedRunnerCache(t)
	d := &delayedBindingDocker{rows: rows, started: make(chan struct{}), release: make(chan struct{})}
	s.command = d
	return s, gateway, d
}

func (d *delayedBindingDocker) duringCheck(t *testing.T, check, action func() error) error {
	t.Helper()
	checked, done := make(chan error, 1), make(chan error, 1)
	go func() { checked <- check() }()
	select {
	case <-d.started:
	case err := <-checked:
		t.Fatalf("未发起 Docker 检查: %v", err)
	}
	go func() { done <- action() }()
	var err error
	select {
	case err = <-done:
		close(d.release)
	case <-time.After(time.Second):
		close(d.release)
		t.Error("控制操作等待了尚未返回的 Docker 身份检查")
		err = <-done
	}
	result := <-checked
	if err != nil {
		t.Fatalf("并发操作失败: %v", err)
	}
	return result
}

func TestDockerSupervisorMetricsDiscardSupersededFreeze(t *testing.T) {
	for _, tc := range []struct {
		name         string
		unregistered bool
		otherTask    bool
	}{
		{name: "恢复后确认失败"},
		{name: "无出口登记时恢复后确认失败", unregistered: true},
		{name: "另一任务暂停", otherTask: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, gateway, d := newDelayedBindingCache(t)
			d.paused = true
			if tc.unregistered {
				delete(s.endpoints, 42)
			}
			s.metrics[42] = &sandboxTaskMetric{containerID: s.knownContainers[42],
				metric: runner.SandboxTaskMetric{TaskID: 42, CreatedAt: time.Now(), Paused: true}}
			lost := errors.New("解冻后状态回执丢失")
			failOnce := true
			s.command = deploymentMetricsTestCommand(func(ctx context.Context, name string, args ...string) ([]byte, error) {
				if args[0] == "stats" {
					return []byte("0%|8MiB / 1GiB"), nil
				}
				out, err := d.Run(ctx, name, args...)
				if len(args) < 5 || args[3] != `{{.State.Running}}|{{.State.Paused}}` {
					return out, err
				}
				// Docker 已取得旧状态，但采样响应晚于控制请求返回。
				if d.first.CompareAndSwap(false, true) {
					close(d.started)
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-d.release:
						return out, err
					}
				}
				if !d.paused && failOnce {
					failOnce = false
					return nil, lost
				}
				return out, err
			})
			var sample runner.SandboxMetrics
			check := func() error {
				var err error
				sample, err = s.SandboxMetrics(t.Context())
				return err
			}
			err := d.duringCheck(t, check, func() error {
				if tc.otherTask {
					return s.Pause(t.Context(), 43)
				}
				if err := s.Resume(t.Context(), 42); !errors.Is(err, lost) || d.paused {
					return fmt.Errorf("没有重现解冻后确认失败，err=%v", err)
				}
				return nil
			})
			if err != nil || sample.ActiveRunners != 1 || len(sample.Tasks) != 1 {
				t.Fatalf("采样缺失，err=%v", err)
			}
			got := sample.Tasks[0]
			wantUnknown := !tc.otherTask
			if got.Paused != tc.otherTask || got.PauseUnconfirmed != wantUnknown || got.MemoryBytesPeak != 8<<20 {
				t.Errorf("并发控制后的采样错误，paused=%t unknown=%t peak=%d", got.Paused, got.PauseUnconfirmed, got.MemoryBytesPeak)
			}
			if err := check(); err != nil || len(sample.Tasks) != 1 || sample.Tasks[0].PauseUnconfirmed || sample.Tasks[0].Paused != d.paused {
				t.Fatalf("新采样未恢复实际状态，err=%v", err)
			}
			if len(gateway.registered) != 0 {
				t.Fatal("状态采样不得恢复出口权限")
			}
		})
	}
}

func TestDockerSupervisorMetricsRecheckUnconfirmedPause(t *testing.T) {
	s, _, d := newDelayedBindingCache(t)
	s.metrics[42] = &sandboxTaskMetric{containerID: s.knownContainers[42],
		metric: runner.SandboxTaskMetric{TaskID: 42, CreatedAt: time.Now()}}
	lost := errors.New("冻结后状态回执丢失")
	offline := true
	s.command = deploymentMetricsTestCommand(func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if args[0] == "stats" {
			return []byte("0%|8MiB / 1GiB"), nil
		}
		if offline && d.paused && len(args) >= 5 && args[3] == `{{.State.Running}}|{{.State.Paused}}` {
			return nil, lost
		}
		return d.Run(ctx, name, args...)
	})
	if err := s.Pause(t.Context(), 42); !errors.Is(err, lost) || !d.paused {
		t.Fatalf("没有重现冻结后确认失败，err=%v", err)
	}
	for _, unavailable := range []bool{true, false} {
		offline = unavailable
		sample, err := s.SandboxMetrics(t.Context())
		if err != nil || len(sample.Tasks) != 1 {
			t.Fatalf("采样缺失，err=%v", err)
		}
		got := sample.Tasks[0]
		if got.Paused == offline || got.PauseUnconfirmed != offline {
			t.Errorf("状态读取失败=%t，paused=%t unknown=%t", offline, got.Paused, got.PauseUnconfirmed)
		}
	}
}

func TestDockerSupervisorFrozenProcessCheckYieldsToControl(t *testing.T) {
	for _, operation := range []string{"pause", "stop", "unrelated", "cancel"} {
		t.Run(operation, func(t *testing.T) {
			s, _, d := newDelayedBindingCache(t)
			d.paused, d.delayTop = true, true
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			err := d.duringCheck(t, func() error {
				return s.Resume(ctx, 42)
			}, func() error {
				switch operation {
				case "pause":
					return s.Pause(t.Context(), 42)
				case "stop":
					return s.Stop(t.Context(), 42, runner.TaskDestructionCauseClosed)
				case "unrelated":
					return s.Pause(t.Context(), 43)
				default:
					cancel()
					return nil
				}
			})
			if operation == "unrelated" {
				if err != nil || d.paused {
					t.Fatalf("其他任务的暂停不应取消本次恢复: %v", err)
				}
			} else if err == nil || !d.paused {
				t.Fatal("控制状态改变后不得使用旧的进程检查结果解冻")
			}
		})
	}
}

type changedFreezeResolver struct {
	*DockerSupervisor
	docker  *delayedBindingDocker
	changed bool
}

func (r *changedFreezeResolver) Lookup(_ context.Context, taskID int64) (string, bool, error) {
	if !r.changed {
		// 在网关选定恢复路径后，模拟 Docker 实际冻结状态发生变化。
		r.changed = true
		r.docker.paused = !r.docker.paused
	}
	return r.endpoints[taskID], true, nil
}

func TestDockerSupervisorResumeRejectsChangedFreezeState(t *testing.T) {
	for _, paused := range []bool{false, true} {
		t.Run(fmt.Sprintf("initially_paused_%t", paused), func(t *testing.T) {
			s, _, d := newDelayedBindingCache(t)
			d.paused = paused
			signer, gateway := newSandboxServer(t, &changedFreezeResolver{DockerSupervisor: s, docker: d})
			forwarded := false
			gateway.http.Transport = artifactResponseTransport(func(*http.Request) (*http.Response, error) {
				forwarded = true
				return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
			})
			response := httptest.NewRecorder()
			gateway.ServeHTTP(response, lifecycleRequest(t, t.Context(), signer, false))
			if response.Code < 400 || !d.paused || forwarded {
				t.Fatalf("状态改变后仍使用了旧恢复请求，状态码 %d，冻结 %t，转发 %t", response.Code, d.paused, forwarded)
			}
		})
	}
}

func TestDockerSupervisorFrozenEgressConfirmationYieldsToControl(t *testing.T) {
	for _, action := range []string{"pause", "stop", "cancel", "other_task"} {
		t.Run(action, func(t *testing.T) {
			s, gateway, d := newDelayedBindingCache(t)
			d.paused = true
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			initial, err := s.TaskRunnerState(ctx, 42)
			if err != nil {
				t.Fatal(err)
			}
			attempt, err := s.resumeFromState(ctx, 42, initial)
			if err != nil {
				t.Fatal(err)
			}
			endpoint := s.endpoints[42]
			err = d.duringCheck(t, func() error {
				return s.confirmRunnerResume(ctx, 42, attempt, endpoint)
			}, func() error {
				switch action {
				case "pause":
					return s.Pause(ctx, 42)
				case "stop":
					return s.Stop(ctx, 42, runner.TaskDestructionCauseStoppedByUser)
				case "other_task":
					return s.Stop(ctx, 43, runner.TaskDestructionCauseStoppedByUser)
				default:
					cancel()
					return nil
				}
			})
			if action == "other_task" {
				if err != nil || len(gateway.registered) != 1 || gateway.registered[0].taskID != 42 {
					t.Fatalf("其他任务停止后应仍能确认本任务的恢复: %v", err)
				}
			} else if err == nil || len(gateway.registered) != 0 {
				t.Fatal("恢复确认失效后不能重新授权出口")
			}
		})
	}
}

func TestDockerSupervisorBindingDiscardsSupersededResults(t *testing.T) {
	for _, change := range []string{"pause_resume", "revoked", "replaced", "profile", "closing"} {
		t.Run(change, func(t *testing.T) {
			s, gateway, d := newDelayedBindingCache(t)
			d.failFirst = change == "replaced"
			d.failLater = change == "revoked"
			profile := runner.DefaultSandboxProfile()
			s.profiles[42] = profile
			var endpoint string
			err := d.duringCheck(t, func() error {
				var err error
				endpoint, err = s.EnsureWithProfile(t.Context(), 42, profile)
				return err
			}, func() error {
				switch change {
				case "pause_resume":
					if err := s.Pause(t.Context(), 42); err != nil {
						return err
					}
					return s.Resume(t.Context(), 42)
				case "revoked":
					if _, found, err := s.Lookup(t.Context(), 42); err == nil || found {
						return errors.New("模拟检查失败未拒绝缓存地址")
					}
				case "replaced":
					s.mu.Lock()
					s.knownContainers[42] = strings.Repeat("9", 64)
					s.mu.Unlock()
				case "profile":
					// 后续资源更新已被接受，但 Docker 应用失败时也不能回退到旧版本。
					next := profile
					next.Revision++
					if _, err := s.UpdateSandboxProfile(t.Context(), 42, next); err == nil {
						return errors.New("应模拟更新失败")
					}
				case "closing":
					return s.Close(t.Context())
				}
				return nil
			})
			if err == nil || endpoint != "" || len(gateway.registered) != 0 {
				t.Fatal("状态变化后旧检查仍返回地址或重新登记出口")
			}
			switch change {
			case "revoked":
				if len(gateway.closed) != 1 || gateway.closed[0] != 42 {
					t.Fatal("应只撤销核验失败的任务")
				}
			case "closing":
				if len(gateway.closed) != 2 {
					t.Fatal("关闭时应分别释放两个任务")
				}
			default:
				if len(gateway.closed) != 0 {
					t.Fatal("迟到的结果不能撤销当前容器的出口")
				}
			}
		})
	}
}

func TestDockerSupervisorBindingCancelledWaitPreservesRegistration(t *testing.T) {
	s, gateway, d := newDelayedBindingCache(t)
	err := d.duringCheck(t, func() error {
		_, _, err := s.Lookup(t.Context(), 42)
		return err
	}, func() error {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if got, found, err := s.Lookup(ctx, 43); got != "" || found || !errors.Is(err, context.Canceled) {
			return errors.New("取消等待后仍返回了地址或丢失了取消错误")
		}
		return nil
	})
	if err != nil || len(gateway.closed) != 0 {
		t.Fatal("取消排队的请求不应影响正在核验的任务或撤销登记")
	}
}

func TestDockerSupervisorBindingAllowsPauseDuringInspection(t *testing.T) {
	s, _, d := newDelayedBindingCache(t)
	signer, server := newSandboxServer(t, s)
	server.http.Transport = artifactResponseTransport(func(_ *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
	})
	req := lifecycleRequest(t, t.Context(), signer, true)
	err := d.duringCheck(t, func() error {
		_, err := s.Ensure(t.Context(), 43)
		return err
	}, func() error {
		response := httptest.NewRecorder()
		server.ServeHTTP(response, req)
		if response.Code != http.StatusNoContent || !d.paused {
			return fmt.Errorf("暂停请求未确认容器冻结，状态码 %d", response.Code)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("暂停同一实例下的其他任务不应使原核验失效: %v", err)
	}
}

func TestDockerSupervisorBindingStopInvalidatesInspection(t *testing.T) {
	for _, action := range []string{"lookup", "ensure", "batch", "fallback"} {
		t.Run(action, func(t *testing.T) {
			s, gateway, d := newDelayedBindingCache(t)
			d.failFirst = action == "fallback"
			var endpoint string
			var found bool
			err := d.duringCheck(t, func() error {
				var err error
				switch action {
				case "lookup":
					endpoint, found, err = s.Lookup(t.Context(), 42)
				case "ensure":
					endpoint, err = s.Ensure(t.Context(), 42)
				default:
					err = s.ReconcileEgressRegistrations(t.Context())
				}
				return err
			}, func() error {
				return s.Stop(t.Context(), 42, runner.TaskDestructionCauseStoppedByUser)
			})
			if err == nil || endpoint != "" || found || s.endpoints[42] != "" {
				t.Error("停止任务后仍接受了过期的地址核验结果")
			}
			if len(gateway.closed) != 1 || gateway.closed[0] != 42 {
				t.Error("停止任务后只能撤销一次该任务的出口")
			}
			if action == "batch" || action == "fallback" {
				if len(gateway.registered) != 1 || gateway.registered[0].taskID != 43 {
					t.Error("批量检查只应登记仍有效的任务")
				}
			} else if len(gateway.registered) != 0 {
				t.Error("不能恢复已停止任务的出口")
			}
		})
	}
}
