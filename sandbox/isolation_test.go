package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"vermilion/runner"
)

func TestRunnerRejectsUnsafeDeploymentInputs(t *testing.T) {
	for _, name := range []string{"root", "socket", "mount options", "proxy user", "proxy query", "proxy fragment", "proxy path"} {
		t.Run(name, func(t *testing.T) {
			cfg := testConfig()
			proxy, err := url.Parse(cfg.EgressProxyURL)
			if err != nil {
				t.Fatal(err)
			}
			switch name {
			case "root":
				cfg.PublicKeyPath = "/"
			case "socket":
				cfg.EgressProxyCAPath = "/run/docker.sock"
			case "mount options":
				cfg.PublicKeyPath = "/srv/keys/file,rw"
			case "proxy user":
				proxy.User = url.User(rand.Text())
			case "proxy query":
				proxy.RawQuery = rand.Text()
			case "proxy fragment":
				proxy.Fragment = rand.Text()
			case "proxy path":
				proxy.Path = "/" + rand.Text()
			}
			cfg.EgressProxyURL = proxy.String()
			fake := &fakeCommandRunner{}
			if _, err := newTestDockerSupervisor(t, cfg, fake); err == nil || len(fake.calls) != 0 {
				t.Fatal("unsafe configuration accepted")
			} else if strings.Contains(err.Error(), cfg.EgressProxyURL) {
				t.Fatal("diagnostic contains proxy URL")
			}
		})
	}
}

func TestRunnerMountAndResourceBoundary(t *testing.T) {
	cfg := testConfig()
	s, err := newTestDockerSupervisor(t, cfg, &fakeCommandRunner{})
	if err != nil {
		t.Fatal(err)
	}
	for _, snapshot := range []string{"", "/task-snapshot"} {
		args := s.startArgs("fixture", 1, snapshot)
		options := args[:slices.Index(args, cfg.Image)]
		values := func(flag string) []string {
			var found []string
			for i, arg := range options {
				if arg == flag {
					found = append(found, options[i+1])
				}
			}
			return found
		}
		mounts := []string{
			"type=bind,src=" + cfg.PublicKeyPath + ",dst=" + publicKeyMount + ",readonly",
			"type=bind,src=" + cfg.EgressProxyCAPath + ",dst=" + proxyCAMount + ",readonly",
		}
		if snapshot != "" {
			mounts = append(mounts, "type=bind,src="+snapshot+",dst="+skillsMount+",readonly")
		}
		for flag, want := range map[string][]string{
			"--user": {"65532:65532"}, "--cap-drop": {"ALL"},
			"--security-opt": {"no-new-privileges:true", "seccomp=builtin"},
			"--tmpfs":        {"/tmp:rw,nosuid,nodev,mode=1777,size=256m", "/workspace:rw,nosuid,nodev,mode=0777,size=1g", runnerEmptyDataMount},
			"--memory":       {cfg.Memory}, "--memory-swap": {cfg.Memory}, "--pids-limit": {"256"}, "--cpus": {cfg.CPU},
			"--mount": mounts, "--network": {cfg.Network},
		} {
			if !slices.Equal(values(flag), want) {
				t.Errorf("unexpected %s values", flag)
			}
		}
		if !slices.Contains(options, "--read-only") {
			t.Error("root filesystem not read-only")
		}
		for _, arg := range options {
			key, _, _ := strings.Cut(arg, "=")
			switch key {
			case "--env", "-e", "--env-file", "--volume", "-v", "--volumes-from", "--cap-add", "--device", "--privileged", "--pid", "--ipc":
				t.Errorf("unexpected Docker option %s", key)
			}
			if strings.Contains(arg, "docker.sock") {
				t.Error("Docker socket exposed")
			}
		}
	}
}

func TestSandboxLifecycleRejectsUnsignedAndExpired(t *testing.T) {
	resolver := &fakeResolver{}
	signer, gateway := newSandboxServer(t, resolver)
	for route, issue := range map[string]func(int64, time.Duration) (string, error){
		"pause": signer.IssueTaskPause, "resume": signer.IssueTaskResume, "close": signer.IssueTaskClose,
	} {
		expired, err := issue(42, time.Nanosecond)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Millisecond)
		for _, raw := range []string{"", expired} {
			body, err := json.Marshal(map[string]string{"capability": raw})
			if err != nil {
				t.Fatal(err)
			}
			res := httptest.NewRecorder()
			gateway.ServeHTTP(res, httptest.NewRequest(http.MethodPost, "/v1/tasks/"+route, bytes.NewReader(body)))
			if res.Code != http.StatusUnauthorized || len(resolver.lookup)+len(resolver.ensure)+len(resolver.stopped) != 0 {
				t.Errorf("unauthorized %s reached lifecycle handler", route)
			}
		}
	}
}

func TestRunnerCleanupRetainsIdentityOnFailure(t *testing.T) {
	id := strings.Repeat("a", 64)
	current := id
	fail := true
	removals := 0
	fake := &fakeCommandRunner{run: func(_ string, args ...string) ([]byte, error) {
		switch args[0] {
		case "container":
			return []byte(current + "|worker-runner|artex-supervisor|42"), nil
		case "rm":
			removals++
			if args[2] != id {
				t.Fatal("cleanup targeted replacement")
			}
			if fail {
				return nil, context.DeadlineExceeded
			}
			return []byte(id), nil
		}
		return nil, errors.New("unexpected Docker operation")
	}}
	s, err := newTestDockerSupervisor(t, testConfig(), fake)
	if err != nil {
		t.Fatal(err)
	}
	s.knownContainers[42] = id
	s.metrics[42] = &sandboxTaskMetric{containerID: id}
	cause := runner.TaskDestructionCauseHoneypotDetected
	if err := s.Stop(t.Context(), 42, cause); err == nil || s.pendingCleanup[42] != cause || s.knownContainers[42] != id ||
		s.metrics[42].metric.DestroyedAt != nil {
		t.Fatal("cleanup failure must stay pending")
	}
	current, fail = strings.Repeat("b", 64), false
	if err := s.RetryPendingCleanup(t.Context()); err == nil || removals != 1 || s.pendingCleanup[42] != cause ||
		s.metrics[42].metric.DestroyedAt != nil {
		t.Fatal("cleanup crossed ownership boundary")
	}
	current = id
	if err := s.RetryPendingCleanup(t.Context()); err != nil || removals != 2 || s.pendingCleanup[42] != "" || s.knownContainers[42] != "" {
		t.Fatalf("confirmed cleanup not recorded: %v", err)
	}
	if metric := s.metrics[42].metric; metric.DestroyedAt == nil || metric.DestructionCause != cause {
		t.Error("confirmed cleanup lost the original termination cause")
	}
}

func TestTaskNetworkRejectsExtraInterfaceBeforeRegistration(t *testing.T) {
	for _, changeAt := range []int{1, 2} {
		s, fixture, gateway := newTaskRunnerFixture(t)
		samples := 0
		s.command = &fakeCommandRunner{run: func(name string, args ...string) ([]byte, error) {
			output, err := fixture.Run(t.Context(), name, args...)
			if err == nil && args[0] == "container" && args[3] == runnerBindingFormat {
				samples++
				if samples >= changeAt {
					output = []byte(strings.TrimSpace(string(output)) + "|control|" + strings.Repeat("e", 64) + "|192.0.2.11")
				}
			}
			return output, err
		}}
		if endpoint, err := s.Ensure(t.Context(), 42); err == nil || endpoint != "" || s.endpoints[42] != "" {
			t.Errorf("published Runner with an extra network at check %d", changeAt)
		}
		if len(gateway.registered) != changeAt-1 || !slices.Equal(gateway.closed, []int64{42}) ||
			fixture.runnerID != "" || fixture.network.info != nil {
			t.Errorf("incorrect registration or cleanup at check %d", changeAt)
		}
	}
}

func TestSandboxEgressRejectsMixedProtectedAddresses(t *testing.T) {
	for _, addr := range []string{"127.0.0.1", "::1", "::ffff:10.0.0.8", "169.254.1.1", "fe80::1"} {
		policy := &fakeEgressPolicy{response: EgressPolicyResponse{Allowed: true}}
		proxy := newTestEgressProxy(t, policy)
		proxy.resolver = func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.0.2.20"), netip.MustParseAddr(addr)}, nil
		}
		if ip, err := proxy.checkDestination(t.Context(), 42, "fixture", 80, "http"); err == nil || ip.IsValid() ||
			len(policy.requests) != 0 || len(policy.reports) != 1 || policy.reports[0].Category != "protected_destination" {
			t.Fatal("mixed address set was not rejected before policy approval")
		}
	}
}

func TestSandboxEgressStripsPrivateRequestMetadata(t *testing.T) {
	for _, final := range []bool{false, true} {
		p := newTestEgressProxy(t, &fakeEgressPolicy{response: EgressPolicyResponse{Allowed: true}})
		ip := netip.MustParseAddr("192.0.2.10")
		p.registrations[ip] = egressRegistration{taskID: 42, supervisor: "a", generation: 1}
		observed := make(chan *http.Request, 1)
		p.dialer = &fakeEgressDialer{serve: func(conn net.Conn) {
			req, err := http.ReadRequest(bufio.NewReader(conn))
			if err != nil {
				t.Error("could not read forwarded request")
				return
			}
			if _, err := io.Copy(io.Discard, req.Body); err != nil {
				t.Error("could not read request trailers")
				return
			}
			observed <- req
			if _, err := io.WriteString(conn, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"); err != nil {
				t.Error("failed to acknowledge forwarded request")
			}
		}}
		req := httptest.NewRequest(http.MethodPost, "http://192.0.2.20/", strings.NewReader("fixture"))
		req.RemoteAddr = net.JoinHostPort(ip.String(), "12345")
		req.ContentLength = -1
		req.TransferEncoding = []string{"chunked"}
		req.Header["x-ArTeX-Internal"] = []string{"private"}
		req.Header.Set("Proxy-Session", "private")
		req.Header.Set("X-Trace", "public")
		req.Header.Set("Authorization", rand.Text())
		req.Trailer = http.Header{"Proxy-Session": {"private"}, "X-Artex-Internal": {"private"}, "X-Result": {"public"}}
		handler := p.DataHandler()
		if final {
			signed, err := p.signProxyToken(sandboxProxyTokenClaims{
				TaskID: 42, RunnerIP: ip.String(), Generation: 1, Host: req.URL.Hostname(),
				Port: 80, Scheme: "http", Method: req.Method, HTTPHost: req.Host,
			})
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Proxy-Authorization", sandboxProxyAuthorization(signed))
			handler = p.UpstreamHandler()
		}
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != http.StatusNoContent {
			t.Fatalf("final=%t status=%d", final, res.Code)
		}
		got := <-observed
		if got.Header.Get("X-Trace") != "public" || got.Header.Get("Authorization") != req.Header.Get("Authorization") || got.Trailer.Get("X-Result") != "public" {
			t.Errorf("final=%t lost application metadata", final)
		}
		if (got.Header.Get("Proxy-Authorization") != "") == final {
			t.Errorf("final=%t proxy authorization on wrong hop", final)
		}
		for _, h := range []http.Header{got.Header, got.Trailer} {
			if h.Get("X-Artex-Internal") != "" || h.Get("Proxy-Session") != "" {
				t.Errorf("final=%t internal header or trailer forwarded", final)
			}
		}
	}
}
