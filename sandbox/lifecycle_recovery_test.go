package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"vermilion/runner"
)

func lifecycleRequest(t *testing.T, ctx context.Context, signer *runner.Signer, pause bool) *http.Request {
	t.Helper()
	path, issue := "/v1/tasks/resume", signer.IssueTaskResume
	if pause {
		path, issue = "/v1/tasks/pause", signer.IssueTaskPause
	}
	claim, err := issue(42, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]string{"capability": claim})
	if err != nil {
		t.Fatal(err)
	}
	return httptest.NewRequestWithContext(ctx, http.MethodPost, path, bytes.NewReader(body))
}

type changingResumeResolver struct {
	*lifecycleResolver
	afterResume string
	lookupErr   error
}

func (f *changingResumeResolver) Lookup(ctx context.Context, taskID int64) (string, bool, error) {
	if f.state.Paused {
		return f.fakeResolver.Lookup(ctx, taskID)
	}
	return f.afterResume, f.afterResume != "", f.lookupErr
}

func TestSandboxGatewayRejectsChangedEndpointAfterUnfreeze(t *testing.T) {
	receiver := httptest.NewServer(http.NotFoundHandler())
	defer receiver.Close()
	for _, tc := range []struct {
		name string
		next string
		err  error
	}{
		{"changed", receiver.URL + "/changed", nil},
		{"missing", "", nil},
		{"unconfirmed", "", errors.New("模拟容器身份核对失败")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var events []string
			resolver := &changingResumeResolver{
				lifecycleResolver: &lifecycleResolver{
					fakeResolver: &fakeResolver{endpoint: receiver.URL},
					state:        taskRunnerContainerState{Exists: true, Running: true, Paused: true},
					events:       &events,
				},
				afterResume: tc.next, lookupErr: tc.err,
			}
			signer, gateway := newSandboxServer(t, resolver)
			forwarded := false
			gateway.http.Transport = artifactResponseTransport(func(*http.Request) (*http.Response, error) {
				forwarded = true
				return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
			})
			response := httptest.NewRecorder()
			gateway.ServeHTTP(response, lifecycleRequest(t, t.Context(), signer, false))
			if forwarded || response.Code != http.StatusBadGateway || !resolver.state.Paused ||
				len(events) != 2 || events[0] != "docker-resume" || events[1] != "docker-pause" {
				t.Fatalf("解冻后地址失效应拒绝转发并重新冻结，转发=%v 状态码=%d 操作=%v", forwarded, response.Code, events)
			}
		})
	}
}

func TestSandboxGatewayOverlappingLifecycleRequests(t *testing.T) {
	for _, tc := range []struct {
		name         string
		firstPause   bool
		secondPause  bool
		secondStatus int
	}{
		{name: "恢复中再次恢复", secondStatus: http.StatusConflict},
		{name: "暂停中尝试恢复", firstPause: true, secondStatus: http.StatusConflict},
		{name: "暂停优先于未完成的恢复", secondPause: true, secondStatus: http.StatusNoContent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var events []string
			backend := httptest.NewServer(http.NotFoundHandler())
			defer backend.Close()
			resolver := &lifecycleResolver{
				fakeResolver: &fakeResolver{endpoint: backend.URL},
				state:        taskRunnerContainerState{Exists: true, Running: true, Paused: !tc.firstPause},
				events:       &events,
			}
			signer, gateway := newSandboxServer(t, resolver)
			first := lifecycleRequest(t, t.Context(), signer, tc.firstPause)
			second := lifecycleRequest(t, t.Context(), signer, tc.secondPause)
			secondResponse := httptest.NewRecorder()
			// 固定第二次请求到达的时刻，覆盖 Docker 操作与 Runner 确认之间的空隙。
			firstForward := true
			gateway.http.Transport = artifactResponseTransport(func(_ *http.Request) (*http.Response, error) {
				status := http.StatusNoContent
				if firstForward {
					firstForward = false
					gateway.ServeHTTP(secondResponse, second)
					if !tc.secondPause {
						status = http.StatusServiceUnavailable
					}
				}
				return &http.Response{StatusCode: status, Body: http.NoBody}, nil
			})
			response := httptest.NewRecorder()
			gateway.ServeHTTP(response, first)
			if secondResponse.Code != tc.secondStatus || response.Code < 400 || !resolver.state.Paused {
				t.Fatalf("首次=%d 并发=%d 已冻结=%v 操作=%v", response.Code, secondResponse.Code, resolver.state.Paused, events)
			}
			retry := httptest.NewRecorder()
			gateway.ServeHTTP(retry, lifecycleRequest(t, t.Context(), signer, false))
			if retry.Code != http.StatusNoContent || resolver.state.Paused {
				t.Fatalf("先前操作结束后应可重新恢复: %d", retry.Code)
			}
		})
	}
}

func TestTaskControlKeepsUnrelatedTasksIndependent(t *testing.T) {
	s := &Server{}
	first, finishFirst := s.beginTaskControl(t.Context(), 41, false)
	other, finishOther := s.beginTaskControl(t.Context(), 42, false)
	if finishFirst == nil || finishOther == nil {
		t.Fatal("无关任务的恢复不应互相阻塞")
	}
	_, finishPause := s.beginTaskControl(t.Context(), 41, true)
	var parallel sync.WaitGroup
	for range 32 {
		parallel.Go(func() {
			_, finish := s.beginTaskControl(t.Context(), 41, true)
			if finish == nil {
				t.Error("同一任务的保护性暂停不能被拒绝")
				return
			}
			defer finish()
			if _, resume := s.beginTaskControl(t.Context(), 41, false); resume != nil {
				resume()
				t.Error("仍有暂停请求时不能恢复")
			}
		})
	}
	if first.Err() == nil || other.Err() != nil {
		t.Fatal("暂停应只取消同一任务尚未确认的恢复")
	}
	finishFirst()
	parallel.Wait()
	finishPause()
	finishOther()
	if len(s.controls) != 0 {
		t.Fatal("操作结束后仍保留任务控制状态")
	}
}

type recoveryResolver struct {
	*lifecycleResolver
	failResumeCheck bool
	failFreeze      bool
	freezeAttempts  int
}

func (r *recoveryResolver) TaskRunnerState(ctx context.Context, taskID int64) (taskRunnerContainerState, error) {
	if err := ctx.Err(); err != nil {
		return taskRunnerContainerState{}, err
	}
	return r.lifecycleResolver.TaskRunnerState(ctx, taskID)
}

func (r *recoveryResolver) Resume(ctx context.Context, taskID int64) error {
	if err := r.lifecycleResolver.Resume(ctx, taskID); err != nil {
		return err
	}
	if r.failResumeCheck {
		return errors.New("解除冻结后的状态检查失败")
	}
	return nil
}

func (r *recoveryResolver) Pause(ctx context.Context, taskID int64) error {
	r.freezeAttempts++
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > taskRunnerControlTimeout {
		return errors.New("保护性冻结缺少独立的超时限制")
	}
	if r.failFreeze {
		return errors.New("冻结未确认")
	}
	return r.lifecycleResolver.Pause(ctx, taskID)
}

func TestSandboxGatewayFreezesAfterInterruptedControl(t *testing.T) {
	for _, tc := range []struct {
		name            string
		pause           bool
		preCancelled    bool
		invalidAck      bool
		failResumeCheck bool
		failFreeze      bool
	}{
		{name: "暂停等待时请求取消", pause: true},
		{name: "暂停检查前请求取消", pause: true, preCancelled: true},
		{name: "恢复检查前请求取消", preCancelled: true},
		{name: "暂停缺少有效确认", pause: true, invalidAck: true},
		{name: "恢复缺少有效确认", invalidAck: true},
		{name: "解除冻结后请求取消"},
		{name: "解除冻结后状态检查失败", failResumeCheck: true},
		{name: "重新冻结也失败", failResumeCheck: true, failFreeze: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tc.invalidAck {
					w.WriteHeader(http.StatusOK)
					return
				}
				cancel()
				w.WriteHeader(http.StatusServiceUnavailable)
			}))
			defer backend.Close()
			var events []string
			resolver := &recoveryResolver{
				lifecycleResolver: &lifecycleResolver{
					fakeResolver: &fakeResolver{endpoint: backend.URL},
					state:        taskRunnerContainerState{Exists: true, Running: true, Paused: !tc.pause},
					events:       &events,
				},
				failResumeCheck: tc.failResumeCheck, failFreeze: tc.failFreeze,
			}
			signer, gateway := newSandboxServer(t, resolver)
			w := httptest.NewRecorder()
			if tc.preCancelled {
				cancel()
			}
			gateway.ServeHTTP(w, lifecycleRequest(t, ctx, signer, tc.pause))
			wantAttempts := 1
			if tc.preCancelled && !tc.pause {
				wantAttempts = 0
			}
			if w.Code < 400 || resolver.freezeAttempts != wantAttempts || resolver.state.Paused != !tc.failFreeze {
				t.Fatalf("状态码=%d，冻结尝试=%d，已冻结=%v，操作=%v", w.Code, resolver.freezeAttempts, resolver.state.Paused, events)
			}
			if tc.invalidAck && w.Code != http.StatusBadGateway {
				t.Fatalf("收到无效确认后返回状态码 %d，期望 502", w.Code)
			}
			if len(resolver.ensure) != 0 {
				t.Fatal("暂停保护不得创建新容器")
			}
		})
	}
}

type stalledLifecycleResolver struct {
	*recoveryResolver
	stage         string
	lookupTimeout bool
}

func (r *stalledLifecycleResolver) TaskRunnerState(ctx context.Context, taskID int64) (taskRunnerContainerState, error) {
	if r.stage == "initial" {
		return taskRunnerContainerState{}, context.DeadlineExceeded
	}
	return r.recoveryResolver.TaskRunnerState(ctx, taskID)
}

func (r *stalledLifecycleResolver) Lookup(ctx context.Context, taskID int64) (string, bool, error) {
	if r.stage == "lookup" {
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > taskRunnerControlTimeout {
			return "", false, errors.New("地址核验缺少控制时限")
		}
		<-ctx.Done()
		r.lookupTimeout = errors.Is(ctx.Err(), context.DeadlineExceeded)
		return "", false, ctx.Err()
	}
	return r.fakeResolver.Lookup(ctx, taskID)
}

func TestSandboxGatewayFreezesOnControlTimeout(t *testing.T) {
	for _, tc := range []struct {
		name, stage string
		pausing     bool
	}{
		{"pause_state", "initial", true},
		{"pause_lookup", "lookup", true},
		{"pause_ack", "ack", true},
		{"resume_ack", "ack", false},
		{"pause_late_ack", "late", true},
		{"resume_late_ack", "late", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var events []string
			cache, _, _ := newSharedRunnerCache(t)
			resolver := &stalledLifecycleResolver{
				recoveryResolver: &recoveryResolver{lifecycleResolver: &lifecycleResolver{
					fakeResolver: &fakeResolver{endpoint: cache.endpoints[42]},
					state:        taskRunnerContainerState{Exists: true, Running: true, Paused: !tc.pausing},
					events:       &events,
				}},
				stage: tc.stage,
			}
			signer, gateway := newSandboxServer(t, resolver)
			forwarded := false
			gateway.http.Transport = artifactResponseTransport(func(req *http.Request) (*http.Response, error) {
				forwarded = true
				if deadline, ok := req.Context().Deadline(); !ok || time.Until(deadline) > taskRunnerControlTimeout {
					t.Error("等待 Runner 确认未受控制时限约束")
					return nil, context.DeadlineExceeded
				}
				<-req.Context().Done()
				if tc.stage == "late" {
					return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
				}
				return nil, req.Context().Err()
			})
			req := lifecycleRequest(t, t.Context(), signer, tc.pausing)
			response := httptest.NewRecorder()
			gateway.ServeHTTP(response, req)
			if tc.stage == "lookup" && !resolver.lookupTimeout {
				t.Error("地址核验未按控制时限取消")
			}
			if response.Code < 400 || !resolver.state.Paused || resolver.freezeAttempts != 1 {
				t.Errorf("控制失败时应尝试冻结且返回错误，状态码=%d，已冻结=%t，尝试次数=%d",
					response.Code, resolver.state.Paused, resolver.freezeAttempts)
			}
			if forwarded != (tc.stage == "ack" || tc.stage == "late") || len(resolver.ensure) != 0 {
				t.Error("身份确认失败时不得转发，保护性冻结不得创建容器")
			}
		})
	}
}

func TestSandboxGatewayFreezesOnlyVerifiedContainer(t *testing.T) {
	s, gateway, d := newDelayedBindingCache(t)
	s.knownContainers[42] = s.knownContainers[43]
	signer, server := newSandboxServer(t, s)
	response := httptest.NewRecorder()
	server.ServeHTTP(response, lifecycleRequest(t, t.Context(), signer, true))
	if response.Code != http.StatusBadGateway || d.paused || d.first.Load() || len(gateway.registered) > 0 {
		t.Fatal("容器归属不匹配时不能暂停、转发或登记")
	}
}

func TestSandboxGatewayFreezesWhenEgressRevocationFails(t *testing.T) {
	s, gateway, d := newDelayedBindingCache(t)
	d.failFirst = true
	close(d.release)
	gateway.err = errors.New("模拟出口网关不可用")
	signer, server := newSandboxServer(t, s)
	server.http.Transport = artifactResponseTransport(func(_ *http.Request) (*http.Response, error) {
		t.Error("归属检查失败时仍向缓存地址转发")
		return nil, errors.New("不应发起请求")
	})
	response := httptest.NewRecorder()
	server.ServeHTTP(response, lifecycleRequest(t, t.Context(), signer, true))
	if response.Code != http.StatusBadGateway || !d.first.Load() || !d.paused {
		t.Fatal("出口撤销失败时仍须尝试冻结已核实的本地容器，并保留错误状态")
	}
}

func TestSandboxGatewayResumeAfterExternalFreeze(t *testing.T) {
	base := t.TempDir()
	key := filepath.Join(base, "public", "runner.pub")
	signer, err := runner.LoadOrCreateSigner(filepath.Join(base, "control", "private.key"), key)
	if err != nil {
		t.Fatal(err)
	}
	worker, err := runner.NewServer(runner.ServerConfig{PublicKeyPath: key, Workspace: filepath.Join(base, "workspace")})
	if err != nil {
		t.Fatal(err)
	}
	var events []string
	cache, _, _ := newSharedRunnerCache(t)
	controller := &lifecycleResolver{
		fakeResolver: &fakeResolver{endpoint: cache.endpoints[42]},
		state:        taskRunnerContainerState{Exists: true, Running: true, Paused: true},
		events:       &events,
	}
	gateway, err := NewServer(key, controller)
	if err != nil {
		t.Fatal(err)
	}
	var forwarded []string
	legacy := true
	gateway.http.Transport = artifactResponseTransport(func(r *http.Request) (*http.Response, error) {
		forwarded = append(forwarded, r.URL.Path)
		response := httptest.NewRecorder()
		if legacy && r.URL.Path == runner.ResumeFrozenTaskPath {
			http.NotFound(response, r)
		} else {
			worker.ServeHTTP(response, r)
		}
		return response.Result(), nil
	})
	call := func(req *http.Request) int {
		response := httptest.NewRecorder()
		gateway.ServeHTTP(response, req)
		return response.Code
	}
	// 不能由外部调用者自行指定容器状态。
	direct := lifecycleRequest(t, t.Context(), signer, false)
	direct.URL.Path = runner.ResumeFrozenTaskPath
	if code := call(direct); code != http.StatusUnauthorized || len(forwarded) != 0 || len(events) != 0 {
		t.Fatalf("Supervisor 不应接受外部指定的解冻路径，状态码 %d", code)
	}
	if code := call(lifecycleRequest(t, t.Context(), signer, false)); code < 400 || !controller.state.Paused || len(forwarded) != 1 {
		t.Fatal("旧版 Runner 未确认清理时应重新冻结且不降级重试")
	}
	legacy = false
	stale := lifecycleRequest(t, t.Context(), signer, false)
	if code := call(lifecycleRequest(t, t.Context(), signer, false)); code != http.StatusNoContent || controller.state.Paused {
		t.Fatalf("真实 Runner 没有确认解冻后的清理，状态码 %d", code)
	}
	if code := call(lifecycleRequest(t, t.Context(), signer, false)); code != http.StatusNoContent || len(forwarded) != 3 ||
		forwarded[1] != runner.ResumeFrozenTaskPath || forwarded[2] != "/v1/tasks/resume" {
		t.Fatal("已解冻的任务重复恢复时不能再次清理")
	}
	if code := call(stale); code != http.StatusConflict || !controller.state.Paused {
		t.Fatal("解冻清理前签发的旧请求必须被拒绝")
	}
}
