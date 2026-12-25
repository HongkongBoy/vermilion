package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"testing"
	"time"
)

func signedLifecycleCall(t *testing.T, ctx context.Context, s *Server, signer *Signer, path string) int {
	t.Helper()
	issue := signer.IssueTaskResume
	switch path {
	case "/v1/tasks/pause":
		issue = signer.IssueTaskPause
	case "/v1/tasks/revoke":
		issue = signer.IssueTaskRevocation
	}
	claim, err := issue(19, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(revokeRequest{Capability: claim})
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	s.ServeHTTP(recorder, httptest.NewRequestWithContext(ctx, http.MethodPost, path, bytes.NewReader(body)))
	return recorder.Code
}

func TestRunnerResumeAfterUnacknowledgedFreeze(t *testing.T) {
	for _, frozen := range []bool{false, true} {
		name, path := "running", "/v1/tasks/resume"
		if frozen {
			name, path = "frozen", ResumeFrozenTaskPath
		}
		t.Run(name, func(t *testing.T) {
			signer, s, _ := newRunnerTestServer(t)
			// 模拟 Docker 独立冻结，Runner 没收到暂停指令，仍持有一个未结束的请求。
			work := &activeHTTPRequest{}
			stopped := false
			work.cancel = func() {
				stopped = true
				s.untrackHTTP(19, work)
			}
			other := &activeHTTPRequest{cancel: func() { t.Error("不能终止其他任务") }}
			s.activeHTTP[19] = map[*activeHTTPRequest]struct{}{work: {}}
			s.activeHTTP[20] = map[*activeHTTPRequest]struct{}{other: {}}
			code := signedLifecycleCall(t, t.Context(), s, signer, path)
			if code != http.StatusNoContent || stopped != frozen || s.taskHasActiveWork(19) == frozen || s.taskPaused(19) {
				t.Fatalf("容器此前已冻结=%v，恢复响应=%d，旧工作已终止=%v", frozen, code, stopped)
			}
		})
	}
}

func TestRunnerResumeCannotOverrideLaterPause(t *testing.T) {
	for _, reason := range []string{"pause", "revoke", "cancel"} {
		t.Run(reason, func(t *testing.T) {
			signer, s, _ := newRunnerTestServer(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			s.paused[19] = true
			work := &activeHTTPRequest{}
			// 让后来的暂停恰好在旧工作退出和此前恢复确认之间完成。
			work.cancel = func() {
				s.untrackHTTP(19, work)
				if reason == "cancel" {
					cancel()
				} else if code := signedLifecycleCall(t, t.Context(), s, signer, "/v1/tasks/"+reason); code != http.StatusNoContent {
					t.Fatalf("后发的控制请求返回 %d", code)
				}
			}
			s.activeHTTP[19] = map[*activeHTTPRequest]struct{}{work: {}}
			code := signedLifecycleCall(t, ctx, s, signer, "/v1/tasks/resume")
			if code < 400 || !s.taskPaused(19) || s.taskHasActiveWork(19) {
				t.Fatalf("失效的恢复请求不应重新放行任务，状态码=%d，暂停=%v", code, s.taskPaused(19))
			}
			if code := signedLifecycleCall(t, t.Context(), s, signer, "/v1/tasks/resume"); code != http.StatusNoContent || s.taskPaused(19) {
				t.Fatalf("操作结束后重新发起的恢复应能成功，状态码=%d", code)
			}
		})
	}
}

func TestRunnerResumeRequiresExclusiveDrain(t *testing.T) {
	signer, s, _ := newRunnerTestServer(t)
	started := make(chan struct{})
	release := make(chan struct{})
	work := &activeHTTPRequest{}
	work.cancel = func() {
		close(started)
		<-release
		s.untrackHTTP(19, work)
	}
	s.activeHTTP[19] = map[*activeHTTPRequest]struct{}{work: {}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	code := make(chan int, 1)
	claim, err := signer.IssueTaskResume(19, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(revokeRequest{Capability: claim})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		response := httptest.NewRecorder()
		s.ServeHTTP(response, httptest.NewRequestWithContext(ctx, http.MethodPost, ResumeFrozenTaskPath, bytes.NewReader(body)))
		code <- response.Code
	}()
	select {
	case <-started:
	case result := <-code:
		t.Fatalf("清理前即完成恢复，状态码 %d", result)
	case <-time.After(time.Second):
		close(release)
		t.Fatal("未开始清理旧工作")
	}
	if !s.taskPaused(19) {
		t.Error("清理过程中应保持暂停")
	}
	if got := signedLifecycleCall(t, t.Context(), s, signer, "/v1/tasks/resume"); got != http.StatusConflict {
		t.Errorf("重叠恢复应返回冲突，实际 %d", got)
	}
	duringDrain := Capability{TaskID: 19, IssuedAt: time.Now().UnixNano()}
	if s.trackHTTP(duringDrain, &activeHTTPRequest{}) {
		t.Error("清理时不允许登记新工作")
	}
	cmd := exec.Command("sleep", "0")
	if err := s.startTaskCommand(t.Context(), duringDrain, cmd); err == nil || cmd.Process != nil {
		if cmd.Process != nil {
			if err := cmd.Wait(); err != nil {
				t.Errorf("结束意外启动的测试进程失败: %v", err)
			}
			s.untrackCommand(19, cmd)
		}
		t.Error("清理结束前不应启动进程")
	}
	cancel()
	close(release)
	if got := <-code; got != http.StatusConflict || !s.taskPaused(19) {
		t.Fatalf("清理期间断线后应保持暂停，状态码 %d", got)
	}
}
