package sandbox

import (
	"bufio"
	"context"
	"crypto/rand"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func localEgressAdmin(t *testing.T, s *DockerSupervisor) *EgressProxy {
	t.Helper()
	proxy := newTestEgressProxy(t, &fakeEgressPolicy{})
	admin := httptest.NewServer(proxy.AdminHandler())
	t.Cleanup(admin.Close)
	client, err := NewEgressAdminClient(admin.URL, proxy.adminToken, s.cfg.Instance)
	if err != nil {
		t.Fatal(err)
	}
	s.egress = client
	return proxy
}

func TestDockerSupervisorFrozenEgressUntilRunnerAck(t *testing.T) {
	s, _, d := newDelayedBindingCache(t)
	d.first.Store(true)
	proxy := localEgressAdmin(t, s)
	ctx := t.Context()
	if err := s.ReconcileEgressRegistrations(ctx); err != nil {
		t.Fatal(err)
	}
	remote := func(id int64) string { return strings.TrimPrefix(s.endpoints[id], "http://") }
	ip, original, err := proxy.registrationForRemote(remote(42))
	if err != nil {
		t.Fatal(err)
	}
	// 只跟踪本机合成请求，不连接任何上游。暂停成功必须等已建立连接释放后才能返回。
	active, release, established, ok := proxy.trackRegisteredRequest(ctx, ip, 42, original.generation)
	if !ok || !established() {
		t.Fatal("无法登记已建立请求")
	}
	defer release()
	released := make(chan struct{})
	go func() {
		<-active.Done()
		release()
		close(released)
	}()
	paused := func() {
		t.Helper()
		if _, _, err := proxy.registrationForRemote(remote(42)); err == nil {
			t.Error("任务处于冻结或等待恢复确认期间，仍获准使用出口")
		}
		if _, other, err := proxy.registrationForRemote(remote(43)); err != nil || other.taskID != 43 {
			t.Fatal("其他任务的登记不应受影响")
		}
	}
	signer, gateway := newSandboxServer(t, s)
	ack := false
	gateway.http.Transport = artifactResponseTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/v1/tasks/pause" {
			return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
		}
		if d.paused {
			t.Fatal("恢复请求到达时容器尚未解除冻结")
		}
		if err := s.ReconcileEgressRegistrations(ctx); err != nil {
			t.Fatal(err)
		}
		paused()
		if !ack {
			return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: http.NoBody}, nil
		}
		return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
	})
	call := func(pause bool) int {
		response := httptest.NewRecorder()
		gateway.ServeHTTP(response, lifecycleRequest(t, ctx, signer, pause))
		return response.Code
	}
	if code := call(true); code != http.StatusNoContent || !d.paused {
		t.Fatalf("暂停未确认，状态码 %d", code)
	}
	select {
	case <-released:
	case <-time.After(300 * time.Millisecond):
		t.Error("暂停返回后，原出口请求仍未被取消")
	}
	paused()
	if endpoint, err := s.Ensure(ctx, 42); err == nil || endpoint != "" {
		t.Error("暂停时仍向业务请求返回了任务地址")
	}
	if err := s.ReconcileEgressRegistrations(ctx); err != nil {
		t.Fatal(err)
	}
	paused()
	if code := call(false); code < 400 || !d.paused {
		t.Fatalf("Runner 拒绝恢复后未重新冻结，状态码 %d", code)
	}
	paused()
	proxy = localEgressAdmin(t, s)
	if err := s.ReconcileEgressRegistrations(ctx); err != nil {
		t.Fatal(err)
	}
	paused()
	ack = true
	if code := call(false); code != http.StatusNoContent || d.paused {
		t.Fatalf("Runner 确认后未恢复，状态码 %d", code)
	}
	if got, registration, err := proxy.registrationForRemote(remote(42)); err != nil || got != ip || registration.taskID != 42 {
		t.Fatal("确认恢复后，任务地址没有重新取得本任务的出口登记")
	}
}

func TestDockerSupervisorFrozenEgressChecksRunnerAck(t *testing.T) {
	for _, change := range []string{"address", "network", "frozen", "unavailable", "later_resume"} {
		t.Run(change, func(t *testing.T) {
			s, _, d := newDelayedBindingCache(t)
			d.first.Store(true)
			ctx := t.Context()
			proxy := localEgressAdmin(t, s)
			if err := s.ReconcileEgressRegistrations(ctx); err != nil {
				t.Fatal(err)
			}
			if err := s.Pause(ctx, 42); err != nil {
				t.Fatal(err)
			}
			name, err := s.sandboxName(42)
			if err != nil {
				t.Fatal(err)
			}
			original := d.rows[name]
			remote := strings.TrimPrefix(s.endpoints[42], "http://")
			signer, gateway := newSandboxServer(t, s)
			attempts := 0
			gateway.http.Transport = artifactResponseTransport(func(*http.Request) (*http.Response, error) {
				attempts++
				// 最后一次地址查询已经结束，模拟 Runner 清理旧任务期间发生的变化。
				if attempts == 1 {
					switch change {
					case "address":
						d.rows[name] = strings.Replace(original, netip.MustParseAddrPort(remote).Addr().String(), "192.0.2.50", 1)
					case "network":
						d.rows[name] = strings.Replace(original, "|"+s.cfg.Network+"|", "|other|", 1)
					case "frozen":
						d.rows[name] = strings.Replace(original, "|true|false|", "|true|true|", 1)
					case "unavailable":
						d.failLater = true
					case "later_resume":
						if err := s.Pause(ctx, 42); err != nil {
							t.Fatal(err)
						}
						if err := s.Resume(ctx, 42); err != nil {
							t.Fatal(err)
						}
					}
				}
				return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
			})
			resume := func() int {
				response := httptest.NewRecorder()
				gateway.ServeHTTP(response, lifecycleRequest(t, ctx, signer, false))
				return response.Code
			}
			code := resume()
			if _, _, err := proxy.registrationForRemote(remote); err == nil {
				t.Error("过期确认重新开放了原任务地址的出口")
			}
			if attempts != 1 || code != http.StatusBadGateway || !d.paused {
				t.Fatalf("过期确认应触发重新冻结，确认次数 %d，状态码 %d，冻结 %t", attempts, code, d.paused)
			}
			d.rows[name], d.failLater = original, false
			if code := resume(); code != http.StatusNoContent || attempts != 2 || d.paused {
				t.Fatalf("重新核对后应能恢复任务，状态码 %d", code)
			}
			if _, reg, err := proxy.registrationForRemote(remote); err != nil || reg.taskID != 42 {
				t.Fatal("新确认未恢复对应任务的出口")
			}
		})
	}
}

func TestDockerSupervisorAdoptsFrozenEgressWithoutAccess(t *testing.T) {
	runners, rows := pausedRecoveryBatch(t)
	s, err := newTestDockerSupervisor(t, testConfig(), &fakeCommandRunner{output: []byte(strings.Join(rows, "\n"))})
	if err != nil {
		t.Fatal(err)
	}
	proxy := localEgressAdmin(t, s)
	if err := s.adoptPausedTaskRunners(context.Background(), runners); err != nil {
		t.Fatal(err)
	}
	for _, binding := range runners {
		remote := strings.TrimPrefix(binding.endpoint, "http://")
		if _, _, err := proxy.registrationForRemote(remote); err == nil {
			t.Error("重启接管冻结任务时授予了出口访问权限")
		}
		ip := netip.MustParseAddrPort(remote).Addr()
		if err := s.egress.Register(t.Context(), 100, ip.String()); err == nil {
			t.Fatal("暂停任务的地址被其他任务占用")
		}
	}
}

func TestDockerSupervisorFrozenEgressCancelsHTTPResponse(t *testing.T) {
	s, _, d := newDelayedBindingCache(t)
	d.first.Store(true)
	proxy := localEgressAdmin(t, s)
	proxy.policy = &fakeEgressPolicy{response: EgressPolicyResponse{Allowed: true}}
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	if err := s.ReconcileEgressRegistrations(ctx); err != nil {
		t.Fatal(err)
	}
	ip, before, err := proxy.registrationForRemote(strings.TrimPrefix(s.endpoints[42], "http://"))
	if err != nil {
		t.Fatal(err)
	}
	// 只通过 net.Pipe 返回响应头并等待，确认暂停能中断已开始读取的响应体。
	headers := make(chan struct{})
	disconnected := make(chan error, 1)
	proxy.dialer = &fakeEgressDialer{serve: func(conn net.Conn) {
		if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
			disconnected <- err
			return
		}
		if _, err := io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n"); err != nil {
			disconnected <- err
			return
		}
		close(headers)
		var b [1]byte
		_, err := conn.Read(b[:])
		disconnected <- err
	}}
	host := netip.MustParseAddr("192.0.2.20").String()
	claims := sandboxProxyTokenClaims{TaskID: 42, RunnerIP: ip.String(), Generation: before.generation,
		Host: host, HTTPHost: host, Port: 80, Scheme: "http", Method: http.MethodGet}
	active, release, mark, ok := proxy.trackRegisteredRequest(ctx, ip, 42, before.generation)
	if !ok {
		t.Fatal("无法登记模拟 HTTP 请求")
	}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		defer release()
		req := httptest.NewRequestWithContext(active, http.MethodGet, "http://"+host+"/", nil)
		proxy.serveAuthorizedHTTP(httptest.NewRecorder(), req, claims, mark)
	}()
	select {
	case <-headers:
	case <-finished:
		t.Fatal("模拟 HTTP 响应未开始就退出")
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := s.Pause(ctx, 42); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-disconnected:
		if err != io.EOF {
			t.Fatalf("模拟 HTTP 连接未正常关闭: %v", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	select {
	case <-finished:
	case <-ctx.Done():
		t.Fatal("HTTP 处理器未退出")
	}
}

func TestDockerSupervisorExternalFreezeRestrictsEgress(t *testing.T) {
	for _, path := range []string{"batch", "single", "ensure"} {
		t.Run(path, func(t *testing.T) {
			s, _, rows := newSharedRunnerCache(t)
			proxy := localEgressAdmin(t, s)
			if path == "single" {
				delete(s.endpoints, 43)
			}
			if err := s.ReconcileEgressRegistrations(t.Context()); err != nil {
				t.Fatal(err)
			}
			name, err := s.sandboxName(42)
			if err != nil {
				t.Fatal(err)
			}
			remote := strings.TrimPrefix(s.endpoints[42], "http://")
			if _, _, err := proxy.registrationForRemote(remote); err != nil {
				t.Fatal(err)
			}
			rows[name] = strings.Replace(rows[name], "|true|false|", "|true|true|", 1)
			if path == "ensure" {
				if endpoint, err := s.Ensure(t.Context(), 42); err == nil || endpoint != "" {
					t.Fatal("外部冻结后仍返回业务地址")
				}
			} else if err := s.ReconcileEgressRegistrations(t.Context()); err != nil {
				t.Fatal(err)
			}
			if _, _, err := proxy.registrationForRemote(remote); err == nil {
				t.Fatal("核实外部冻结后仍存在活动出口")
			}
		})
	}
}

func TestEgressSuspensionClosesConnectionsAndRejectsStaleResume(t *testing.T) {
	s, _, _ := newSharedRunnerCache(t)
	proxy := localEgressAdmin(t, s)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	conn := socksTestConn{peer}
	remote := conn.RemoteAddr().String()
	ip := netip.MustParseAddrPort(remote).Addr()
	if err := s.egress.Register(ctx, 42, ip.String()); err != nil {
		t.Fatal(err)
	}
	_, before, err := proxy.registrationForRemote(remote)
	if err != nil {
		t.Fatal(err)
	}
	connected, closeConn := context.WithCancel(ctx)
	defer closeConn()
	if !proxy.trackSOCKS(conn, before, closeConn) || !proxy.markSOCKSEstablished(conn, before) {
		t.Fatal("无法登记模拟连接")
	}
	defer proxy.untrackSOCKS(conn)
	first, second := rand.Text(), rand.Text()
	closed := make(chan error, 1)
	go func() { closed <- s.egress.SetRegistrationPaused(ctx, 42, ip.String(), first, true) }()
	select {
	case <-connected.Done():
		if ctx.Err() != nil {
			t.Fatal("网关未取消已建立的连接")
		}
	case err := <-closed:
		t.Fatalf("旧连接释放前就完成暂停: %v", err)
	}
	if err := s.egress.SetRegistrationPaused(ctx, 42, ip.String(), first, false); err == nil {
		t.Fatal("残留连接未退出时允许了恢复")
	}
	proxy.untrackSOCKS(conn)
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
	if err := s.egress.Register(ctx, 42, ip.String()); err == nil {
		t.Fatal("普通重登记不应覆盖暂停")
	}
	if err := s.egress.SetRegistrationPaused(ctx, 42, ip.String(), second, true); err != nil {
		t.Fatal(err)
	}
	if err := s.egress.SetRegistrationPaused(ctx, 42, ip.String(), first, false); err == nil {
		t.Fatal("旧恢复请求不应覆盖新的暂停")
	}
	if _, _, err := proxy.registrationForRemote(remote); err == nil {
		t.Fatal("出口在收到本轮确认前已放行")
	}
	if err := s.egress.SetRegistrationPaused(ctx, 42, ip.String(), second, false); err != nil {
		t.Fatal(err)
	}
	_, after, err := proxy.registrationForRemote(remote)
	if err != nil || after.generation == before.generation {
		t.Fatal("恢复后应更新登记版本")
	}
	if _, release, _, ok := proxy.trackRegisteredRequest(ctx, ip, 42, before.generation); ok {
		release()
		t.Fatal("恢复后接受了冻结前的请求")
	}
}

func TestDockerSupervisorLegacyEgressGatewayKeepsFrozenTaskClosed(t *testing.T) {
	s, _, d := newDelayedBindingCache(t)
	d.first.Store(true)
	proxy := newTestEgressProxy(t, &fakeEgressPolicy{})
	handler := proxy.AdminHandler()
	legacyGateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			http.NotFound(w, r)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(legacyGateway.Close)
	client, err := NewEgressAdminClient(legacyGateway.URL, proxy.adminToken, s.cfg.Instance)
	if err != nil {
		t.Fatal(err)
	}
	s.egress = client
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := s.ReconcileEgressRegistrations(ctx); err != nil {
		t.Fatal(err)
	}
	remote := strings.TrimPrefix(s.endpoints[42], "http://")
	if _, _, err := proxy.registrationForRemote(remote); err != nil {
		t.Fatal("precondition: task should have an active gateway registration")
	}

	s.mu.Lock()
	err = s.suspendEgressLocked(ctx, 42)
	s.mu.Unlock()
	if err == nil {
		t.Fatal("unsupported suspension must be reported")
	}
	if s.egressHolds[42] == "" {
		t.Fatal("failed suspension must retain a fail-closed hold")
	}
	if _, _, err := proxy.registrationForRemote(remote); err == nil {
		t.Fatal("legacy fallback left a frozen task with active gateway access")
	}
	if err := s.ReconcileEgressRegistrations(ctx); err == nil {
		t.Fatal("reconciliation must report that the legacy gateway cannot restore a frozen reservation")
	}
	if _, _, err := proxy.registrationForRemote(remote); err == nil {
		t.Fatal("reconciliation reopened a frozen task through the legacy gateway")
	}
}
