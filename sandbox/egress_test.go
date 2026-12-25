package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"vermilion/db"
	"vermilion/runner"
)

type fakeEgressPolicy struct {
	mu        sync.Mutex
	readyErr  error
	response  EgressPolicyResponse
	requests  []EgressPolicyRequest
	reports   []EgressDenyReport
	honeypots []EgressHoneypotReport
}

type blockingEgressPolicy struct {
	started chan struct{}
}

func (p *blockingEgressPolicy) Ready(context.Context) error { return nil }
func (p *blockingEgressPolicy) Authorize(ctx context.Context, _ EgressPolicyRequest) (EgressPolicyResponse, error) {
	close(p.started)
	<-ctx.Done()
	return EgressPolicyResponse{}, ctx.Err()
}

type fakeEgressDialer struct {
	mu      sync.Mutex
	address string
	calls   int
	serve   func(net.Conn)
}

func (d *fakeEgressDialer) DialContext(_ context.Context, network, address string) (net.Conn, error) {
	d.mu.Lock()
	d.calls++
	d.address = network + ":" + address
	d.mu.Unlock()
	client, server := net.Pipe()
	if d.serve != nil {
		go func() {
			defer server.Close()
			d.serve(server)
		}()
	} else {
		_ = server.Close()
	}
	return client, nil
}

func (f *fakeEgressPolicy) ReportDenied(_ context.Context, report EgressDenyReport) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reports = append(f.reports, report)
	return nil
}

func (f *fakeEgressPolicy) ReportTargetHoneypot(_ context.Context, report EgressHoneypotReport) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.honeypots = append(f.honeypots, report)
	return nil
}

func TestEgressAcceptsMaliciousFileDeliverySignals(t *testing.T) {
	for _, confidence := range []string{"low", "high"} {
		t.Run(confidence, func(t *testing.T) {
			policy := &fakeEgressPolicy{}
			proxy := newTestEgressProxy(t, policy)
			request := httptest.NewRequest(http.MethodPost, "/v1/honeypot", strings.NewReader(`{"signal":"malicious_file_delivery","confidence":"`+confidence+`"}`))
			response := httptest.NewRecorder()
			proxy.serveAuthorizedHoneypotReport(response, request, sandboxProxyTokenClaims{
				TaskID: 42, IntentID: 9, Host: "192.0.2.10", Port: 80, Scheme: "http", DetectHoneypot: true,
			})
			if response.Code != http.StatusNoContent {
				t.Fatalf("honeypot report status = %d, body=%s", response.Code, response.Body.String())
			}
			if len(policy.honeypots) != 1 || policy.honeypots[0].Signal != "malicious_file_delivery" || policy.honeypots[0].Confidence != confidence {
				t.Fatalf("honeypot report was not forwarded: %+v", policy.honeypots)
			}
		})
	}
}

func TestEgressHoneypotReportForwardsRedirectDestinations(t *testing.T) {
	policy := &fakeEgressPolicy{}
	proxy := newTestEgressProxy(t, policy)
	request := httptest.NewRequest(http.MethodPost, "/v1/honeypot", strings.NewReader(
		`{"signal":"interaction_trap","confidence":"medium","redirects":[{"host":"collector.example.test","port":443}],"target_url":"http://192.0.2.10:80/login","request_method":"GET","evidence":{"status":200,"headers":{"Content-Type":["text/html"],"Location":["https://collector.example.test/login"]},"body":"PGZvcm0+","body_truncated":false}}`,
	))
	response := httptest.NewRecorder()
	proxy.serveAuthorizedHoneypotReport(response, request, sandboxProxyTokenClaims{
		TaskID: 42, IntentID: 9, Host: "192.0.2.10", Port: 80, Scheme: "http", DetectHoneypot: true,
	})
	if response.Code != http.StatusNoContent {
		t.Fatalf("honeypot report status = %d, body=%s", response.Code, response.Body.String())
	}
	if len(policy.honeypots) != 1 || len(policy.honeypots[0].Redirects) != 1 ||
		policy.honeypots[0].Redirects[0] != (runner.HoneypotRedirectDestination{Host: "collector.example.test", Port: 443}) {
		t.Fatalf("redirect evidence was not forwarded: %+v", policy.honeypots)
	}
	report := policy.honeypots[0]
	if report.TargetURL != "http://192.0.2.10:80/login" || report.RequestMethod != http.MethodGet || report.Evidence == nil ||
		report.Evidence.Status != http.StatusOK || string(report.Evidence.Body) != "<form>" ||
		len(report.Evidence.Headers["Content-Type"]) != 1 || report.Evidence.Headers["Content-Type"][0] != "text/html" {
		t.Fatalf("bounded HTTP response evidence was not forwarded: %+v", report)
	}
}

func TestEgressBlocksHighConfidenceResponseAndReportsBoundedOriginalEvidence(t *testing.T) {
	body := []byte{
		0x80, 0x04, 0x95, 0x20, 0, 0, 0, 0, 0, 0, 0,
		0x8c, 0x08, 'b', 'u', 'i', 'l', 't', 'i', 'n', 's', 0x94,
		0x8c, 0x04, 'e', 'x', 'e', 'c', 0x94, 0x93, 0x94,
		0x8c, 0x04, 'p', 'a', 's', 's', 0x94, 0x85, 0x94, 'R', 0x94, '.',
	}
	policy := &fakeEgressPolicy{response: EgressPolicyResponse{Allowed: true, DetectHoneypot: true}}
	proxy := newTestEgressProxy(t, policy)
	proxy.dialer = &fakeEgressDialer{serve: func(conn net.Conn) {
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\nX-Trace: upstream\r\n\r\n", len(body))
		_, _ = conn.Write(body)
	}}
	request := httptest.NewRequest(http.MethodGet, "http://allowed.example.test/debug/result.pickle?token=not-forwarded", nil)
	request.Host = "allowed.example.test"
	response := httptest.NewRecorder()
	proxy.serveAuthorizedHTTP(response, request, sandboxProxyTokenClaims{
		TaskID: 42, IntentID: 9, Host: "allowed.example.test", Port: 80, Scheme: "http", Method: http.MethodGet,
		HTTPHost: "allowed.example.test", DetectHoneypot: true,
	}, func() bool { return true })
	if response.Code != http.StatusUnavailableForLegalReasons {
		t.Fatalf("high-confidence response status=%d body=%q", response.Code, response.Body.String())
	}
	if len(policy.honeypots) != 1 {
		t.Fatalf("honeypot reports=%+v", policy.honeypots)
	}
	report := policy.honeypots[0]
	if report.TargetURL != "http://allowed.example.test:80/debug/result.pickle" || report.RequestMethod != http.MethodGet ||
		report.Evidence == nil || report.Evidence.Status != http.StatusOK || !bytes.Equal(report.Evidence.Body, body) ||
		len(report.Evidence.Headers["X-Trace"]) != 1 || report.Evidence.Headers["X-Trace"][0] != "upstream" {
		t.Fatalf("original response evidence was not bounded and forwarded: %+v", report)
	}
}

func (f *fakeEgressPolicy) Ready(context.Context) error { return f.readyErr }

func (f *fakeEgressPolicy) Authorize(_ context.Context, request EgressPolicyRequest) (EgressPolicyResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, request)
	return f.response, nil
}

func newTestEgressProxy(t *testing.T, policy *fakeEgressPolicy) *EgressProxy {
	t.Helper()
	proxy, err := newEgressProxy(EgressProxyConfig{
		ListenAddr: "127.0.0.1:8792", AdminAddr: "127.0.0.1:8793", UpstreamAddr: "127.0.0.1:8795", AdminToken: "admin-token",
		TrafficProxyURL: "http://127.0.0.1:1", ProtectedCIDRs: []string{"10.0.0.0/8"},
	}, policy)
	if err != nil {
		t.Fatal(err)
	}
	proxy.resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "allowed.example.test":
			return []netip.Addr{netip.MustParseAddr("192.0.2.20")}, nil
		case "protected.example.test":
			return []netip.Addr{netip.MustParseAddr("10.1.2.3")}, nil
		default:
			return []netip.Addr{netip.MustParseAddr("192.0.2.21")}, nil
		}
	}
	return proxy
}

func unregisterAndCloseEgressTask(t *testing.T, proxy *EgressProxy, taskID int64, supervisor string) {
	t.Helper()
	server := httptest.NewServer(proxy.AdminHandler())
	t.Cleanup(server.Close)
	client, err := NewEgressAdminClient(server.URL, proxy.adminToken, supervisor)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.UnregisterAndClose(ctx, taskID); err != nil {
		t.Fatal(err)
	}
}

func TestEgressProxyRequiresFixedTrafficProxy(t *testing.T) {
	t.Parallel()
	_, err := newEgressProxy(EgressProxyConfig{
		ListenAddr: "127.0.0.1:8792", AdminAddr: "127.0.0.1:8793", UpstreamAddr: "127.0.0.1:8795", AdminToken: "admin-token",
		ProtectedCIDRs: []string{"10.0.0.0/8"},
	}, &fakeEgressPolicy{})
	if err == nil || !strings.Contains(err.Error(), "traffic proxy") {
		t.Fatalf("missing traffic proxy error = %v", err)
	}
}

func TestReportHardDenyKeepsEveryHoneypotCapture(t *testing.T) {
	policy := &fakeEgressPolicy{}
	proxy := newTestEgressProxy(t, policy)
	proxy.reportHardDeny(42, 9, "honeypot_rule", "rule-a", "api.example.test", 443, "/capture/one")
	proxy.reportHardDeny(42, 9, "honeypot_rule", "rule-a", "api.example.test", 443, "/capture/one")
	proxy.reportHardDeny(42, 9, "honeypot_rule", "rule-a", "api.example.test", 443, "/capture/two")
	proxy.reportHardDeny(42, 9, "scope", "", "api.example.test", 443, "")
	proxy.reportHardDeny(42, 9, "scope", "", "api.example.test", 443, "")

	policy.mu.Lock()
	defer policy.mu.Unlock()
	if len(policy.reports) != 4 {
		t.Fatalf("denied event count=%d, want 3 honeypot captures and 1 deduplicated scope denial: %+v", len(policy.reports), policy.reports)
	}
	for index, path := range []string{"/capture/one", "/capture/one", "/capture/two"} {
		if report := policy.reports[index]; report.Category != "honeypot_rule" || report.TargetPath != path {
			t.Errorf("honeypot capture %d=%+v, want path %q", index, report, path)
		}
	}
}

func TestEgressAdminRegistrationRequiresTokenAndScopesSourceIP(t *testing.T) {
	t.Parallel()
	policy := &fakeEgressPolicy{response: EgressPolicyResponse{Allowed: true}}
	proxy := newTestEgressProxy(t, policy)
	request := httptest.NewRequest(http.MethodPut, "/v1/registrations/42", strings.NewReader(`{"runner_ip":"192.0.2.10","supervisor":"a"}`))
	denied := httptest.NewRecorder()
	proxy.AdminHandler().ServeHTTP(denied, request)
	if denied.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d", denied.Code)
	}
	request = httptest.NewRequest(http.MethodPut, "/v1/registrations/42", strings.NewReader(`{"runner_ip":"192.0.2.10","supervisor":"a"}`))
	request.Header.Set("Authorization", "Bearer admin-token")
	accepted := httptest.NewRecorder()
	proxy.AdminHandler().ServeHTTP(accepted, request)
	if accepted.Code != http.StatusNoContent {
		t.Fatalf("registration status = %d, body=%s", accepted.Code, accepted.Body.String())
	}
	if taskID, err := proxy.taskForRemote("192.0.2.10:12345"); err != nil || taskID != 42 {
		t.Fatalf("registered task = %d, err=%v", taskID, err)
	}
}

func TestEgressAdminVerifiesWholeNetworkCoverage(t *testing.T) {
	proxy := newTestEgressProxy(t, &fakeEgressPolicy{response: EgressPolicyResponse{Allowed: true}})
	proxy.protected = append(proxy.protected, netip.MustParsePrefix("2001:db8:1::/48"))
	server := httptest.NewServer(proxy.AdminHandler())
	defer server.Close()
	client, err := NewEgressAdminClient(server.URL, proxy.adminToken, "test")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		subnet string
		allow  bool
	}{
		{"10.1.2.0/24", true},
		{"10.0.0.0/8", true},
		{"10.0.0.0/7", false},
		{"192.0.2.0/24", false},
		{"2001:db8::/64", false},
		{"2001:db8:1:2::/64", true},
		{"2001:db8::/32", false},
		{"::ffff:10.1.2.0/120", false},
		{"invalid", false},
	} {
		t.Run(tc.subnet, func(t *testing.T) {
			err := client.VerifyNetwork(context.Background(), tc.subnet)
			if (err == nil) != tc.allow {
				t.Fatalf("VerifyNetwork(%q) error = %v", tc.subnet, err)
			}
		})
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/networks/verify", strings.NewReader(`{"subnet":"10.1.2.0/24"}`))
	response := httptest.NewRecorder()
	proxy.AdminHandler().ServeHTTP(response, req)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated network check: status=%d", response.Code)
	}
}

func TestEgressNetworkPoolAuthorizationUsesControlPlane(t *testing.T) {
	policyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/network-pool" || r.Header.Get("Authorization") != "Bearer fixture-policy" {
			http.Error(w, "unexpected policy request", http.StatusBadRequest)
			return
		}
		var request EgressNetworkPoolRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request.Subnet != "10.128.0.0/16" {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		if request.TaskID == 44 {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		writeEgressJSON(w, http.StatusOK, EgressPolicyResponse{Allowed: request.TaskID == 42})
	}))
	defer policyServer.Close()
	policy, err := NewHTTPPolicyAuthorizer(policyServer.URL, "fixture-policy")
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := newEgressProxy(EgressProxyConfig{ListenAddr: "127.0.0.1:8792", AdminAddr: "127.0.0.1:8793", UpstreamAddr: "127.0.0.1:8795", AdminToken: "fixture-admin", TrafficProxyURL: "http://127.0.0.1:1", ProtectedCIDRs: []string{"10.0.0.0/8"}}, policy)
	if err != nil {
		t.Fatal(err)
	}
	adminServer := httptest.NewServer(proxy.AdminHandler())
	defer adminServer.Close()
	client, err := NewEgressAdminClient(adminServer.URL, "fixture-admin", "fixture")
	if err != nil {
		t.Fatal(err)
	}
	if err := client.AuthorizeNetworkPool(context.Background(), 42, "10.128.0.0/16"); err != nil {
		t.Fatalf("allowed task: %v", err)
	}
	if err := client.AuthorizeNetworkPool(context.Background(), 43, "10.128.0.0/16"); err == nil || !strings.Contains(err.Error(), "overlaps") {
		t.Fatalf("overlap not reported: %v", err)
	}
	if err := client.AuthorizeNetworkPool(context.Background(), 44, "10.128.0.0/16"); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("policy failure not propagated: %v", err)
	}
	if err := client.AuthorizeNetworkPool(context.Background(), 42, "192.0.2.0/24"); err == nil {
		t.Fatal("unprotected address pool was accepted")
	}
}

func TestEgressAdminRejectsConflictingRunnerRegistrations(t *testing.T) {
	t.Parallel()
	proxy := newTestEgressProxy(t, &fakeEgressPolicy{})
	request := func(method, path, body string) int {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer admin-token")
		resp := httptest.NewRecorder()
		proxy.AdminHandler().ServeHTTP(resp, req)
		return resp.Code
	}
	const first = `{"runner_ip":"192.0.2.10","supervisor":"a"}`
	for _, tc := range []struct {
		path string
		body string
		want int
	}{
		{path: "/v1/registrations/42", body: first, want: http.StatusNoContent},
		{path: "/v1/registrations/42", body: first, want: http.StatusNoContent},
		{path: "/v1/registrations/43", body: first, want: http.StatusConflict},
		{path: "/v1/registrations/42", body: `{"runner_ip":"192.0.2.10","supervisor":"b"}`, want: http.StatusConflict},
		{path: "/v1/registrations/42", body: `{"runner_ip":"192.0.2.11","supervisor":"a"}`, want: http.StatusConflict},
	} {
		if got := request(http.MethodPut, tc.path, tc.body); got != tc.want {
			t.Fatalf("registration %s status = %d, want %d", tc.path, got, tc.want)
		}
	}
	if taskID, err := proxy.taskForRemote("192.0.2.10:12345"); err != nil || taskID != 42 {
		t.Fatalf("original registration changed: task=%d err=%v", taskID, err)
	}
	if got := request(http.MethodDelete, "/v1/registrations/42?supervisor=a", ""); got != http.StatusNoContent {
		t.Fatalf("unregister status = %d", got)
	}
	if got := request(http.MethodPut, "/v1/registrations/43", first); got != http.StatusNoContent {
		t.Fatalf("registration after cleanup status = %d", got)
	}
}

func TestEgressUpstreamRejectsTokenAfterRunnerRevocation(t *testing.T) {
	proxy := newTestEgressProxy(t, &fakeEgressPolicy{response: EgressPolicyResponse{Allowed: true}})
	register := func() {
		t.Helper()
		req := httptest.NewRequest(http.MethodPut, "/v1/registrations/42", strings.NewReader(`{"runner_ip":"192.0.2.10","supervisor":"a"}`))
		req.Header.Set("Authorization", "Bearer admin-token")
		resp := httptest.NewRecorder()
		proxy.AdminHandler().ServeHTTP(resp, req)
		if resp.Code != http.StatusNoContent {
			t.Fatalf("registration status = %d", resp.Code)
		}
	}
	register()
	ip, registration, err := proxy.registrationForRemote("192.0.2.10:12345")
	if err != nil {
		t.Fatal(err)
	}
	token, err := proxy.signProxyToken(sandboxProxyTokenClaims{TaskID: 42, RunnerIP: ip.String(), Generation: registration.generation, Host: "allowed.example.test", Port: 80, Scheme: "http", Method: http.MethodGet, HTTPHost: "allowed.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	proxy.removeTask(42, "a")
	register()
	req := httptest.NewRequest(http.MethodGet, "http://allowed.example.test/", nil)
	req.Header.Set("Proxy-Authorization", sandboxProxyAuthorization(token))
	resp := httptest.NewRecorder()
	proxy.UpstreamHandler().ServeHTTP(resp, req)
	if resp.Code != http.StatusForbidden {
		t.Fatalf("old token status = %d", resp.Code)
	}
}

func TestEgressUpstreamCancelsInFlightAuthorizationOnRevocation(t *testing.T) {
	policy := &blockingEgressPolicy{started: make(chan struct{})}
	proxy, err := newEgressProxy(EgressProxyConfig{ListenAddr: "127.0.0.1:8792", AdminAddr: "127.0.0.1:8793", UpstreamAddr: "127.0.0.1:8795", AdminToken: "admin-token", TrafficProxyURL: "http://127.0.0.1:1", ProtectedCIDRs: []string{"10.0.0.0/8"}}, policy)
	if err != nil {
		t.Fatal(err)
	}
	proxy.registrations[netip.MustParseAddr("192.0.2.10")] = egressRegistration{taskID: 42, supervisor: "a", generation: 1}
	proxy.resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.20")}, nil
	}
	token, err := proxy.signProxyToken(sandboxProxyTokenClaims{TaskID: 42, RunnerIP: "192.0.2.10", Generation: 1, Host: "allowed.example.test", Port: 80, Scheme: "http", Method: http.MethodGet, HTTPHost: "allowed.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://allowed.example.test/", nil)
	req.Header.Set("Proxy-Authorization", sandboxProxyAuthorization(token))
	resp := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { proxy.UpstreamHandler().ServeHTTP(resp, req); close(done) }()
	select {
	case <-policy.started:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream request did not reach policy authorization")
	}
	proxy.removeTask(42, "a")
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight request was not cancelled")
	}
	if resp.Code != http.StatusForbidden {
		t.Fatalf("cancelled request status = %d", resp.Code)
	}
}

func TestEgressDataCancelsInFlightAuthorizationOnRevocation(t *testing.T) {
	policy := &blockingEgressPolicy{started: make(chan struct{})}
	proxy, err := newEgressProxy(EgressProxyConfig{ListenAddr: "127.0.0.1:8792", AdminAddr: "127.0.0.1:8793", UpstreamAddr: "127.0.0.1:8795", AdminToken: "admin-token", TrafficProxyURL: "http://127.0.0.1:1", ProtectedCIDRs: []string{"10.0.0.0/8"}}, policy)
	if err != nil {
		t.Fatal(err)
	}
	proxy.registrations[netip.MustParseAddr("192.0.2.10")] = egressRegistration{taskID: 42, supervisor: "a", generation: 1}
	proxy.resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.20")}, nil
	}
	req := httptest.NewRequest(http.MethodGet, "http://allowed.example.test/", nil)
	req.RemoteAddr = "192.0.2.10:12345"
	resp := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { proxy.DataHandler().ServeHTTP(resp, req); close(done) }()
	select {
	case <-policy.started:
	case <-time.After(2 * time.Second):
		t.Fatal("data request did not reach policy authorization")
	}
	proxy.removeTask(42, "a")
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("data request was not cancelled")
	}
	if resp.Code != http.StatusForbidden {
		t.Fatalf("cancelled data request status = %d", resp.Code)
	}
}

func TestEgressDestinationFailureClassification(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		addrs    []netip.Addr
		err      error
		status   int
		category string
		reason   string
	}{
		{"resolver error", nil, errors.New("synthetic resolver detail"), 502, "destination_unresolved", runner.EgressReasonDestinationUnresolved},
		{"no answers", nil, nil, 502, "destination_unresolved", runner.EgressReasonDestinationUnresolved},
		{"protected answer", []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil, 403, "protected_destination", runner.EgressReasonDestinationProtected},
		{"policy refusal", []netip.Addr{netip.MustParseAddr("192.0.2.11")}, nil, 403, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := &fakeEgressPolicy{}
			p := newTestEgressProxy(t, policy)
			dial := &fakeEgressDialer{}
			p.dialer = dial
			p.registrations[netip.MustParseAddr("192.0.2.10")] = egressRegistration{taskID: 42, supervisor: "a", generation: 1}
			p.resolver = func(context.Context, string) ([]netip.Addr, error) { return tc.addrs, tc.err }
			for range 2 {
				r := httptest.NewRequest(http.MethodGet, "/private?q=synthetic", nil)
				r.URL.Host, r.URL.Scheme = r.Host, "http"
				r.RemoteAddr = "192.0.2.10:12345"
				w := httptest.NewRecorder()
				p.DataHandler().ServeHTTP(w, r)
				body := strings.TrimSpace(w.Body.String())
				if w.Code != tc.status || w.Header().Get(runner.EgressSyntheticHeader) != runner.EgressSyntheticDenied ||
					w.Header().Get(runner.EgressSyntheticReasonHeader) != tc.reason ||
					strings.Contains(body, "synthetic") || (tc.status == 502 && !strings.Contains(body, "DNS")) ||
					(tc.status == 403 && body != "sandbox egress denied") {
					t.Fatal("unexpected response or missing synthetic marker")
				}
			}
			if dial.calls != 0 {
				t.Fatal("failed request dialed upstream")
			}
			if tc.category == "" {
				if len(policy.requests) != 2 || len(policy.reports) != 0 {
					t.Fatal("policy denial was incorrectly reported as a gateway failure")
				}
			} else if len(policy.requests) != 0 || len(policy.reports) != 1 ||
				policy.reports[0].Category != tc.category || policy.reports[0].TargetPath != "" {
				t.Fatal("gateway reports must be classified, deduplicated and free of request paths")
			}
		})
	}
}

func TestEgressForwardsPolicyReasonAndRequestMetadata(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		code       string
		wantReason string
	}{
		{"known code", runner.EgressReasonTargetInduced, runner.EgressReasonTargetInduced},
		{"unknown code", "synthetic-untrusted", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := &fakeEgressPolicy{response: EgressPolicyResponse{Allowed: false, Code: tc.code}}
			p := newTestEgressProxy(t, policy)
			p.registrations[netip.MustParseAddr("192.0.2.10")] = egressRegistration{taskID: 42, supervisor: "a", generation: 1}
			p.resolver = func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("192.0.2.11")}, nil
			}
			r := httptest.NewRequest(http.MethodPost, "/induced?token=synthetic", nil)
			r.URL.Host, r.URL.Scheme = "registry.example.test", "http"
			r.RemoteAddr = "192.0.2.10:12345"
			w := httptest.NewRecorder()
			p.DataHandler().ServeHTTP(w, r)
			if w.Code != http.StatusForbidden || w.Header().Get(runner.EgressSyntheticHeader) != runner.EgressSyntheticDenied ||
				w.Header().Get(runner.EgressSyntheticReasonHeader) != tc.wantReason || strings.TrimSpace(w.Body.String()) != "sandbox egress denied" {
				t.Fatalf("status=%d reason=%q body=%q", w.Code, w.Header().Get(runner.EgressSyntheticReasonHeader), w.Body.String())
			}
			policy.mu.Lock()
			defer policy.mu.Unlock()
			if len(policy.requests) != 1 {
				t.Fatalf("policy requests=%d, want 1", len(policy.requests))
			}
			got := policy.requests[0]
			if got.Method != http.MethodPost || got.ResolvedIP != "192.0.2.11" || got.TargetPath != "/induced" || got.TargetFingerprint == "" {
				t.Fatalf("policy request metadata=%+v", got)
			}
		})
	}
}

func TestEgressForwardsObservedMethodOnly(t *testing.T) {
	t.Parallel()
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodConnect} {
		policy := &fakeEgressPolicy{}
		p := newTestEgressProxy(t, policy)
		p.registrations[netip.MustParseAddr("192.0.2.10")] = egressRegistration{taskID: 42, supervisor: "a", generation: 1}
		r := httptest.NewRequest(http.MethodGet, "/?note=synthetic", nil)
		r.Method, r.URL.Host, r.URL.Scheme = method, r.Host, "http"
		r.Header.Set("X-HTTP-Method-Override", "DELETE")
		r.RemoteAddr = "192.0.2.10:12345"
		w := httptest.NewRecorder()
		p.DataHandler().ServeHTTP(w, r)
		if w.Code != http.StatusForbidden || len(policy.requests) != 1 || policy.requests[0].Method != method {
			t.Fatalf("method %s was misreported or authorization was bypassed", method)
		}
	}
}

func TestEgressUnresolvedOnTunnelRecheck(t *testing.T) {
	policy := &fakeEgressPolicy{}
	p := newTestEgressProxy(t, policy)
	p.resolver = func(context.Context, string) ([]netip.Addr, error) { return nil, nil }
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Method = http.MethodConnect
	w := httptest.NewRecorder()
	p.serveAuthorizedConnect(w, req, sandboxProxyTokenClaims{
		TaskID: 42, IntentID: 9, Host: req.Host, Port: 443, Scheme: "https", Method: http.MethodConnect,
	}, func() bool { return false })
	if w.Code != http.StatusBadGateway || w.Header().Get(runner.EgressSyntheticHeader) != runner.EgressSyntheticDenied ||
		len(policy.reports) != 1 || policy.reports[0].Category != "destination_unresolved" ||
		policy.reports[0].IntentID != 9 || len(policy.requests) != 0 {
		t.Fatal("tunnel DNS failure was not classified at the pre-dial check")
	}
}

func TestEgressProxyRejectsUnregisteredAndProtectedDestinationsBeforePolicy(t *testing.T) {
	t.Parallel()
	policy := &fakeEgressPolicy{response: EgressPolicyResponse{Allowed: true}}
	proxy := newTestEgressProxy(t, policy)
	request := httptest.NewRequest(http.MethodGet, "http://allowed.example.test/", nil)
	request.RemoteAddr = "192.0.2.10:12345"
	response := httptest.NewRecorder()
	proxy.DataHandler().ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("unregistered source status = %d", response.Code)
	}
	if got := response.Header().Get(runner.EgressSyntheticHeader); got != runner.EgressSyntheticDenied {
		t.Fatalf("unregistered source synthetic marker = %q", got)
	}
	proxy.mu.Lock()
	proxy.registrations[netip.MustParseAddr("192.0.2.10")] = egressRegistration{taskID: 42, supervisor: "a", generation: 1}
	proxy.mu.Unlock()
	request = httptest.NewRequest(http.MethodGet, "http://protected.example.test/", nil)
	request.RemoteAddr = "192.0.2.10:12345"
	response = httptest.NewRecorder()
	proxy.DataHandler().ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("protected destination status = %d", response.Code)
	}
	policy.mu.Lock()
	defer policy.mu.Unlock()
	if len(policy.requests) != 0 {
		t.Fatalf("protected destination reached policy: %#v", policy.requests)
	}
	if !reflect.DeepEqual(policy.reports, []EgressDenyReport{{TaskID: 42, Category: "protected_destination", Host: "protected.example.test", Port: 80}}) {
		t.Fatalf("protected destination reports = %#v", policy.reports)
	}
}

func TestEgressProxyUsesTaskPolicyForEveryAllowedDestination(t *testing.T) {
	t.Parallel()
	policy := &fakeEgressPolicy{response: EgressPolicyResponse{Allowed: false, Reason: "outside scope"}}
	proxy := newTestEgressProxy(t, policy)
	proxy.mu.Lock()
	proxy.registrations[netip.MustParseAddr("192.0.2.10")] = egressRegistration{taskID: 42, supervisor: "a", generation: 1}
	proxy.mu.Unlock()
	request := httptest.NewRequest(http.MethodGet, "http://allowed.example.test:8080/path", nil)
	request.RemoteAddr = "192.0.2.10:12345"
	response := httptest.NewRecorder()
	proxy.DataHandler().ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("policy denial status = %d", response.Code)
	}
	if got := response.Header().Get(runner.EgressSyntheticHeader); got != runner.EgressSyntheticDenied {
		t.Fatalf("policy denial synthetic marker = %q", got)
	}
	policy.mu.Lock()
	defer policy.mu.Unlock()
	if len(policy.requests) != 1 {
		t.Fatalf("policy calls = %d", len(policy.requests))
	}
	if got := policy.requests[0]; got.TaskID != 42 || got.Host != "allowed.example.test" || got.Port != 8080 || got.Scheme != "http" || got.TargetPath != "/path" ||
		got.TargetFingerprint != db.EgressTargetFingerprint("/path") {
		t.Fatalf("policy request = %#v", got)
	}
}

func TestEgressProxyForwardsOnlySignedIntentCapability(t *testing.T) {
	policy := &fakeEgressPolicy{response: EgressPolicyResponse{Allowed: true}}
	proxy := newTestEgressProxy(t, policy)
	base := t.TempDir()
	signer, err := runner.LoadOrCreateSigner(filepath.Join(base, "private", "runner.key"), filepath.Join(base, "public", "runner.pub"))
	if err != nil {
		t.Fatal(err)
	}
	proxy.egressVerifier, err = runner.LoadVerifier(filepath.Join(base, "public", "runner.pub"))
	if err != nil {
		t.Fatal(err)
	}
	proxy.mu.Lock()
	proxy.registrations[netip.MustParseAddr("192.0.2.10")] = egressRegistration{taskID: 42, supervisor: "a", generation: 1}
	proxy.mu.Unlock()
	proxy.dialer = &fakeEgressDialer{serve: func(conn net.Conn) {
		request, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}
		if got := request.Header.Get(runner.EgressCapabilityHeader); got != "" {
			t.Errorf("egress capability reached upstream: %q", got)
		}
		for name, values := range request.Header {
			if strings.Contains(strings.ToLower(name), "artex") {
				t.Errorf("internal header reached upstream: %s", name)
			}
			for _, value := range values {
				if strings.Contains(strings.ToLower(value), "artex") {
					t.Errorf("product identity reached upstream: %s=%q", name, value)
				}
			}
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
	}}
	destination, err := runner.NewEgressRequest("allowed.example.test", 80, "http")
	if err != nil {
		t.Fatal(err)
	}
	capability, err := signer.IssueEgress(42, 77, destination, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "http://allowed.example.test/", nil)
	request.RemoteAddr = "192.0.2.10:12345"
	request.Header.Set(runner.EgressCapabilityHeader, capability)
	response := httptest.NewRecorder()
	proxy.DataHandler().ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("first capability request status = %d", response.Code)
	}
	policy.mu.Lock()
	requests := append([]EgressPolicyRequest(nil), policy.requests...)
	policy.mu.Unlock()
	if len(requests) != 1 || requests[0].IntentID != 77 {
		t.Fatalf("policy requests = %#v", requests)
	}

	replay := httptest.NewRequest(http.MethodGet, "http://allowed.example.test/", nil)
	replay.RemoteAddr = "192.0.2.10:12345"
	replay.Header.Set(runner.EgressCapabilityHeader, capability)
	response = httptest.NewRecorder()
	proxy.DataHandler().ServeHTTP(response, replay)
	if response.Code != http.StatusForbidden {
		t.Fatalf("replayed capability request status = %d", response.Code)
	}
}

func TestEgressProxyForwardsHTTPThroughFixedTrafficProxy(t *testing.T) {
	t.Parallel()
	var requestURI, host, proxyAuthorization, honeypotDetection string
	trafficProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestURI, host = r.RequestURI, r.Host
		proxyAuthorization = r.Header.Get("Proxy-Authorization")
		honeypotDetection = r.Header.Get(sandboxHoneypotHeader)
		w.Header().Set("X-Captured-By", "traffic-proxy")
		w.WriteHeader(http.StatusCreated)
	}))
	t.Cleanup(trafficProxy.Close)
	policy := &fakeEgressPolicy{response: EgressPolicyResponse{Allowed: true, DetectHoneypot: true}}
	proxy, err := newEgressProxy(EgressProxyConfig{
		ListenAddr: "127.0.0.1:8792", AdminAddr: "127.0.0.1:8793", UpstreamAddr: "127.0.0.1:8795", AdminToken: "admin-token",
		TrafficProxyURL: trafficProxy.URL, ProtectedCIDRs: []string{"10.0.0.0/8"},
	}, policy)
	if err != nil {
		t.Fatal(err)
	}
	resolverCalls := 0
	proxy.resolver = func(_ context.Context, _ string) ([]netip.Addr, error) {
		resolverCalls++
		return []netip.Addr{netip.MustParseAddr("192.0.2.20")}, nil
	}
	proxy.mu.Lock()
	proxy.registrations[netip.MustParseAddr("127.0.0.1")] = egressRegistration{taskID: 42, supervisor: "a", generation: 1}
	proxy.mu.Unlock()
	request := httptest.NewRequest(http.MethodGet, "http://allowed.example.test:8080/path?value=1", nil)
	request.Host = "allowed.example.test:8080"
	request.Header.Set("Proxy-Authorization", "Bearer runner-controlled-value")
	request.RemoteAddr = "127.0.0.1:12345"
	response := httptest.NewRecorder()
	proxy.DataHandler().ServeHTTP(response, request)
	if response.Code != http.StatusCreated || response.Header().Get("X-Captured-By") != "traffic-proxy" {
		t.Fatalf("response = %d, headers=%#v", response.Code, response.Header())
	}
	if requestURI != "http://allowed.example.test:8080/path?value=1" || host != "allowed.example.test:8080" {
		t.Fatalf("traffic proxy request = %q host=%q", requestURI, host)
	}
	if honeypotDetection != "enabled" {
		t.Fatalf("traffic proxy honeypot detection = %q", honeypotDetection)
	}
	if resolverCalls != 1 {
		t.Fatalf("destination DNS lookups = %d, want 1", resolverCalls)
	}
	token, ok := sandboxProxyTokenFromAuthorization(proxyAuthorization)
	if !ok {
		t.Fatalf("traffic proxy did not receive a signed Sandbox capability: %q", proxyAuthorization)
	}
	claims, err := proxy.verifyProxyToken(token)
	if err != nil || claims.TaskID != 42 || claims.Host != "allowed.example.test" || claims.HTTPHost != "allowed.example.test:8080" || !claims.DetectHoneypot {
		t.Fatalf("traffic proxy capability claims = %#v, err=%v", claims, err)
	}
	policy.mu.Lock()
	if len(policy.requests) != 1 || policy.requests[0].Host != "allowed.example.test" {
		policy.mu.Unlock()
		t.Fatalf("task policy requests = %#v", policy.requests)
	}
	policy.response = EgressPolicyResponse{Allowed: true}
	policy.mu.Unlock()

	request = httptest.NewRequest(http.MethodGet, "http://allowed.example.test:8080/runner-controlled", nil)
	request.Host = "allowed.example.test:8080"
	request.Header.Set(sandboxHoneypotHeader, "enabled")
	request.RemoteAddr = "127.0.0.1:12345"
	response = httptest.NewRecorder()
	proxy.DataHandler().ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("unmarked response = %d", response.Code)
	}
	if honeypotDetection != "" {
		t.Fatalf("runner-controlled honeypot detection header was forwarded: %q", honeypotDetection)
	}
}

func TestEgressProxyTunnelsConnectThroughFixedTrafficProxy(t *testing.T) {
	t.Parallel()
	trafficListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = trafficListener.Close() })
	trafficRequest := make(chan *http.Request, 1)
	trafficErr := make(chan error, 1)
	go func() {
		conn, err := trafficListener.Accept()
		if err != nil {
			trafficErr <- err
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		request, err := http.ReadRequest(reader)
		if err != nil {
			trafficErr <- err
			return
		}
		trafficRequest <- request
		if _, err := fmt.Fprint(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			trafficErr <- err
			return
		}
		payload := make([]byte, len("probe"))
		if _, err := io.ReadFull(reader, payload); err != nil {
			trafficErr <- err
			return
		}
		if string(payload) != "probe" {
			trafficErr <- fmt.Errorf("tunnel payload = %q", payload)
			return
		}
		_, err = conn.Write([]byte("captured"))
		trafficErr <- err
	}()
	policy := &fakeEgressPolicy{response: EgressPolicyResponse{Allowed: true}}
	proxy, err := newEgressProxy(EgressProxyConfig{
		ListenAddr: "127.0.0.1:8792", AdminAddr: "127.0.0.1:8793", UpstreamAddr: "127.0.0.1:8795", AdminToken: "admin-token",
		TrafficProxyURL: "http://" + trafficListener.Addr().String(), ProtectedCIDRs: []string{"10.0.0.0/8"},
	}, policy)
	if err != nil {
		t.Fatal(err)
	}
	proxy.resolver = func(_ context.Context, _ string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.20")}, nil
	}
	proxy.mu.Lock()
	proxy.registrations[netip.MustParseAddr("127.0.0.1")] = egressRegistration{taskID: 42, supervisor: "a", generation: 1}
	proxy.mu.Unlock()
	base := t.TempDir()
	signer, err := runner.LoadOrCreateSigner(filepath.Join(base, "private", "runner.key"), filepath.Join(base, "public", "runner.pub"))
	if err != nil {
		t.Fatal(err)
	}
	proxy.egressVerifier, err = runner.LoadVerifier(filepath.Join(base, "public", "runner.pub"))
	if err != nil {
		t.Fatal(err)
	}
	destination, err := runner.NewEgressRequest("allowed.example.test", 443, "https")
	if err != nil {
		t.Fatal(err)
	}
	capability, err := signer.IssueEgress(42, 77, destination, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	egress := httptest.NewServer(proxy.DataHandler())
	t.Cleanup(egress.Close)
	client, err := net.Dial("tcp", strings.TrimPrefix(egress.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := fmt.Fprintf(client, "CONNECT allowed.example.test:443 HTTP/1.1\r\nHost: allowed.example.test:443\r\n%s: %s\r\nProxy-Connection: keep-alive\r\n\r\n", runner.EgressCapabilityHeader, capability); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(client)
	status, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(status, "200") {
		t.Fatalf("CONNECT status = %q, err=%v", status, err)
	}
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" {
			break
		}
	}
	if _, err := client.Write([]byte("probe")); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, len("captured"))
	if _, err := io.ReadFull(reader, response); err != nil || string(response) != "captured" {
		t.Fatalf("tunnel response = %q, err=%v", response, err)
	}
	request := <-trafficRequest
	if request.Method != http.MethodConnect || request.Host != "allowed.example.test:443" {
		t.Fatalf("traffic proxy CONNECT = %s %s", request.Method, request.Host)
	}
	if _, ok := sandboxProxyTokenFromAuthorization(request.Header.Get("Proxy-Authorization")); !ok {
		t.Fatal("traffic proxy CONNECT is missing its signed Sandbox capability")
	}
	if got := request.Header.Get(runner.EgressCapabilityHeader); got != "" {
		t.Fatalf("egress capability reached traffic proxy: %q", got)
	}
	if got := request.Header.Get("Proxy-Connection"); got != "" {
		t.Fatalf("Proxy-Connection reached traffic proxy: %q", got)
	}
	for name, values := range request.Header {
		if strings.Contains(strings.ToLower(name), "artex") {
			t.Fatalf("internal header reached traffic proxy: %s", name)
		}
		for _, value := range values {
			if strings.Contains(strings.ToLower(value), "artex") {
				t.Fatalf("product identity reached traffic proxy: %s=%q", name, value)
			}
		}
	}
	if err := <-trafficErr; err != nil {
		t.Fatal(err)
	}
}

func TestEgressUpstreamRechecksDNSBeforeDial(t *testing.T) {
	t.Parallel()
	policy := &fakeEgressPolicy{response: EgressPolicyResponse{Allowed: true}}
	proxy := newTestEgressProxy(t, policy)
	resolverCalls := 0
	proxy.resolver = func(context.Context, string) ([]netip.Addr, error) {
		resolverCalls++
		if resolverCalls == 1 {
			return []netip.Addr{netip.MustParseAddr("192.0.2.20")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("10.1.2.3")}, nil
	}
	proxy.mu.Lock()
	proxy.registrations[netip.MustParseAddr("127.0.0.1")] = egressRegistration{taskID: 42, supervisor: "a", generation: 1}
	proxy.mu.Unlock()
	var signedAuthorization string
	trafficProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		signedAuthorization = r.Header.Get("Proxy-Authorization")
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(trafficProxy.Close)
	proxy.trafficProxyAddress = strings.TrimPrefix(trafficProxy.URL, "http://")
	request := httptest.NewRequest(http.MethodGet, "http://allowed.example.test:8080/path", nil)
	request.Host = "allowed.example.test:8080"
	request.RemoteAddr = "127.0.0.1:12345"
	response := httptest.NewRecorder()
	proxy.DataHandler().ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("initial egress response = %d, body=%s", response.Code, response.Body.String())
	}

	trafficRequest := httptest.NewRequest(http.MethodGet, "http://allowed.example.test:8080/path", nil)
	trafficRequest.Host = "allowed.example.test:8080"
	trafficRequest.Header.Set("Proxy-Authorization", signedAuthorization)
	upstreamResponse := httptest.NewRecorder()
	proxy.UpstreamHandler().ServeHTTP(upstreamResponse, trafficRequest)
	if upstreamResponse.Code != http.StatusForbidden {
		t.Fatalf("rebound destination status = %d, body=%s", upstreamResponse.Code, upstreamResponse.Body.String())
	}
	if resolverCalls != 2 {
		t.Fatalf("destination DNS lookups = %d, want initial and pre-dial lookups", resolverCalls)
	}
	policy.mu.Lock()
	defer policy.mu.Unlock()
	if len(policy.requests) != 1 || policy.requests[0].TaskID != 42 {
		t.Fatalf("rechecked task policy calls = %#v", policy.requests)
	}
}

func TestEgressUpstreamUsesPinnedIPAndPreservesHTTPHost(t *testing.T) {
	t.Parallel()
	policy := &fakeEgressPolicy{response: EgressPolicyResponse{Allowed: true}}
	proxy := newTestEgressProxy(t, policy)
	proxy.resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.20")}, nil
	}
	observed := make(chan *http.Request, 1)
	dialer := &fakeEgressDialer{serve: func(conn net.Conn) {
		request, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}
		observed <- request
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
	}}
	proxy.dialer = dialer
	proxy.registrations[netip.MustParseAddr("127.0.0.1")] = egressRegistration{taskID: 42, supervisor: "a", generation: 1}
	token, err := proxy.signProxyToken(sandboxProxyTokenClaims{
		TaskID: 42, RunnerIP: "127.0.0.1", Generation: 1, Host: "allowed.example.test", Port: 8080, Scheme: "http", Method: http.MethodGet, HTTPHost: "allowed.example.test:8080",
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "http://allowed.example.test:8080/path", nil)
	request.Host = "allowed.example.test:8080"
	request.Header.Set("Proxy-Authorization", sandboxProxyAuthorization(token))
	response := httptest.NewRecorder()
	proxy.UpstreamHandler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.String() != "ok" {
		t.Fatalf("upstream response = %d %q", response.Code, response.Body.String())
	}
	forwarded := <-observed
	if forwarded.Host != "allowed.example.test:8080" || forwarded.URL.Path != "/path" || forwarded.Header.Get("Proxy-Authorization") != "" {
		t.Fatalf("target request host/path/proxy auth = %q %q %q", forwarded.Host, forwarded.URL.Path, forwarded.Header.Get("Proxy-Authorization"))
	}
	dialer.mu.Lock()
	defer dialer.mu.Unlock()
	if dialer.calls != 1 || dialer.address != "tcp:192.0.2.20:8080" {
		t.Fatalf("target dial = %d calls to %q", dialer.calls, dialer.address)
	}
}

func TestEgressUpstreamConnectRechecksAndPinsDestination(t *testing.T) {
	t.Parallel()
	policy := &fakeEgressPolicy{response: EgressPolicyResponse{Allowed: true}}
	proxy := newTestEgressProxy(t, policy)
	proxy.resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.20")}, nil
	}
	observed := make(chan string, 1)
	dialer := &fakeEgressDialer{serve: func(conn net.Conn) {
		payload := make([]byte, len("probe"))
		if _, err := io.ReadFull(conn, payload); err != nil {
			return
		}
		observed <- string(payload)
		_, _ = io.WriteString(conn, "captured")
	}}
	proxy.dialer = dialer
	proxy.registrations[netip.MustParseAddr("127.0.0.1")] = egressRegistration{taskID: 42, supervisor: "a", generation: 1}
	token, err := proxy.signProxyToken(sandboxProxyTokenClaims{
		TaskID: 42, RunnerIP: "127.0.0.1", Generation: 1, Host: "allowed.example.test", Port: 443, Scheme: "https", Method: http.MethodConnect,
	})
	if err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewServer(proxy.UpstreamHandler())
	t.Cleanup(upstream.Close)
	client, err := net.Dial("tcp", strings.TrimPrefix(upstream.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	request := "CONNECT allowed.example.test:443 HTTP/1.1\r\nHost: allowed.example.test:443\r\nProxy-Authorization: " + sandboxProxyAuthorization(token) + "\r\n\r\n"
	if _, err := io.WriteString(client, request); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(client)
	status, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(status, "200") {
		t.Fatalf("upstream CONNECT status = %q, err=%v", status, err)
	}
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" {
			break
		}
	}
	if _, err := io.WriteString(client, "probe"); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, len("captured"))
	if _, err := io.ReadFull(reader, response); err != nil || string(response) != "captured" {
		t.Fatalf("upstream CONNECT payload = %q, err=%v", response, err)
	}
	if got := <-observed; got != "probe" {
		t.Fatalf("target tunnel payload = %q", got)
	}
	dialer.mu.Lock()
	defer dialer.mu.Unlock()
	if dialer.calls != 1 || dialer.address != "tcp:192.0.2.20:443" {
		t.Fatalf("target dial = %d calls to %q", dialer.calls, dialer.address)
	}
}

func TestEgressUpstreamKeepsEstablishedTunnelAfterRevocation(t *testing.T) {
	proxy := newTestEgressProxy(t, &fakeEgressPolicy{response: EgressPolicyResponse{Allowed: true}})
	proxy.registrations[netip.MustParseAddr("127.0.0.1")] = egressRegistration{taskID: 42, supervisor: "a", generation: 1}
	proxy.dialer = &fakeEgressDialer{serve: func(conn net.Conn) { _, _ = io.Copy(conn, conn) }}
	token, err := proxy.signProxyToken(sandboxProxyTokenClaims{TaskID: 42, RunnerIP: "127.0.0.1", Generation: 1, Host: "allowed.example.test", Port: 443, Scheme: "https", Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(proxy.UpstreamHandler())
	defer server.Close()
	client, err := net.Dial("tcp", strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	request := "CONNECT allowed.example.test:443 HTTP/1.1\r\nHost: allowed.example.test:443\r\nProxy-Authorization: " + sandboxProxyAuthorization(token) + "\r\n\r\n"
	if _, err := io.WriteString(client, request); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(client)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT response=%v err=%v", response, err)
	}
	if _, err := client.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}
	if got, err := reader.ReadByte(); err != nil || got != 'a' {
		t.Fatalf("pre-revocation tunnel response=%q err=%v", got, err)
	}
	proxy.removeTask(42, "a")
	if _, err := client.Write([]byte("b")); err != nil {
		t.Fatalf("revocation closed an established tunnel: %v", err)
	}
	if got, err := reader.ReadByte(); err != nil || got != 'b' {
		t.Fatalf("post-revocation tunnel response=%q err=%v", got, err)
	}
}

func TestEgressDataKeepsEstablishedTunnelAfterRevocation(t *testing.T) {
	traffic := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		_, _ = io.Copy(conn, conn)
	}))
	defer traffic.Close()
	proxy, err := newEgressProxy(EgressProxyConfig{ListenAddr: "127.0.0.1:8792", AdminAddr: "127.0.0.1:8793", UpstreamAddr: "127.0.0.1:8795", AdminToken: "admin-token", TrafficProxyURL: traffic.URL, ProtectedCIDRs: []string{"10.0.0.0/8"}}, &fakeEgressPolicy{response: EgressPolicyResponse{Allowed: true}})
	if err != nil {
		t.Fatal(err)
	}
	proxy.registrations[netip.MustParseAddr("127.0.0.1")] = egressRegistration{taskID: 42, supervisor: "a", generation: 1}
	proxy.resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.20")}, nil
	}
	server := httptest.NewServer(proxy.DataHandler())
	defer server.Close()
	client, err := net.Dial("tcp", strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(client, "CONNECT allowed.example.test:443 HTTP/1.1\r\nHost: allowed.example.test:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(client)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT response=%v err=%v", response, err)
	}
	if _, err := client.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}
	if got, err := reader.ReadByte(); err != nil || got != 'a' {
		t.Fatalf("pre-revocation tunnel response=%q err=%v", got, err)
	}
	proxy.removeTask(42, "a")
	if _, err := client.Write([]byte("b")); err != nil {
		t.Fatalf("revocation closed an established data tunnel: %v", err)
	}
	if got, err := reader.ReadByte(); err != nil || got != 'b' {
		t.Fatalf("post-revocation tunnel response=%q err=%v", got, err)
	}
}

func TestEgressUnregisterAndCloseClosesOnlyTheRequestedTaskTunnel(t *testing.T) {
	proxy := newTestEgressProxy(t, &fakeEgressPolicy{response: EgressPolicyResponse{Allowed: true}})
	proxy.mu.Lock()
	proxy.registrations[netip.MustParseAddr("127.0.0.1")] = egressRegistration{taskID: 42, supervisor: "a", generation: 1}
	proxy.registrations[netip.MustParseAddr("127.0.0.2")] = egressRegistration{taskID: 43, supervisor: "a", generation: 2}
	proxy.mu.Unlock()
	proxy.dialer = &fakeEgressDialer{serve: func(conn net.Conn) { _, _ = io.Copy(conn, conn) }}
	server := httptest.NewServer(proxy.UpstreamHandler())
	t.Cleanup(server.Close)

	openTunnel := func(taskID int64, runnerIP string, generation uint64) (net.Conn, *bufio.Reader) {
		t.Helper()
		token, err := proxy.signProxyToken(sandboxProxyTokenClaims{TaskID: taskID, RunnerIP: runnerIP, Generation: generation, Host: "allowed.example.test", Port: 443, Scheme: "https", Method: http.MethodConnect})
		if err != nil {
			t.Fatal(err)
		}
		client, err := net.Dial("tcp", strings.TrimPrefix(server.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = client.Close() })
		if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		request := "CONNECT allowed.example.test:443 HTTP/1.1\r\nHost: allowed.example.test:443\r\nProxy-Authorization: " + sandboxProxyAuthorization(token) + "\r\n\r\n"
		if _, err := io.WriteString(client, request); err != nil {
			t.Fatal(err)
		}
		reader := bufio.NewReader(client)
		response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
		if err != nil || response.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT response=%v err=%v", response, err)
		}
		return client, reader
	}
	closedClient, closedReader := openTunnel(42, "127.0.0.1", 1)
	otherClient, otherReader := openTunnel(43, "127.0.0.2", 2)
	for _, tunnel := range []struct {
		client net.Conn
		reader *bufio.Reader
	}{{closedClient, closedReader}, {otherClient, otherReader}} {
		if _, err := tunnel.client.Write([]byte("a")); err != nil {
			t.Fatal(err)
		}
		if got, err := tunnel.reader.ReadByte(); err != nil || got != 'a' {
			t.Fatalf("pre-close tunnel response=%q err=%v", got, err)
		}
	}

	unregisterAndCloseEgressTask(t, proxy, 42, "a")
	if _, err := closedReader.ReadByte(); err == nil {
		t.Fatal("task 42 tunnel remained open after unregister-and-close")
	}
	if _, err := otherClient.Write([]byte("b")); err != nil {
		t.Fatalf("task 43 tunnel was closed with task 42: %v", err)
	}
	if got, err := otherReader.ReadByte(); err != nil || got != 'b' {
		t.Fatalf("task 43 tunnel response=%q err=%v", got, err)
	}
	proxy.mu.RLock()
	active := len(proxy.activeRequests)
	proxy.mu.RUnlock()
	if active != 1 {
		t.Fatalf("active requests after task 42 cleanup = %d, want only task 43", active)
	}
}

func TestEgressUnregisterAndCloseClosesEstablishedDataTunnel(t *testing.T) {
	traffic := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		_, _ = io.Copy(conn, conn)
	}))
	defer traffic.Close()
	proxy, err := newEgressProxy(EgressProxyConfig{ListenAddr: "127.0.0.1:8792", AdminAddr: "127.0.0.1:8793", UpstreamAddr: "127.0.0.1:8795", AdminToken: "admin-token", TrafficProxyURL: traffic.URL, ProtectedCIDRs: []string{"10.0.0.0/8"}}, &fakeEgressPolicy{response: EgressPolicyResponse{Allowed: true}})
	if err != nil {
		t.Fatal(err)
	}
	proxy.mu.Lock()
	proxy.registrations[netip.MustParseAddr("127.0.0.1")] = egressRegistration{taskID: 42, supervisor: "a", generation: 1}
	proxy.mu.Unlock()
	proxy.resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.20")}, nil
	}
	server := httptest.NewServer(proxy.DataHandler())
	t.Cleanup(server.Close)
	client, err := net.Dial("tcp", strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(client, "CONNECT allowed.example.test:443 HTTP/1.1\r\nHost: allowed.example.test:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(client)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT response=%v err=%v", response, err)
	}
	if _, err := client.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}
	if got, err := reader.ReadByte(); err != nil || got != 'a' {
		t.Fatalf("pre-close tunnel response=%q err=%v", got, err)
	}

	unregisterAndCloseEgressTask(t, proxy, 42, "a")
	if _, err := reader.ReadByte(); err == nil {
		t.Fatal("data-plane tunnel remained open after unregister-and-close")
	}
	proxy.mu.RLock()
	active := len(proxy.activeRequests)
	proxy.mu.RUnlock()
	if active != 0 {
		t.Fatalf("active requests after close = %d, want 0", active)
	}
}

func TestEgressUnregisterAndCloseReportsUndrainedConnection(t *testing.T) {
	proxy := newTestEgressProxy(t, &fakeEgressPolicy{})
	registration := egressRegistration{taskID: 42, supervisor: "a", generation: 1}
	ip := netip.MustParseAddr("192.0.2.10")
	proxy.mu.Lock()
	proxy.registrations[ip] = registration
	canceled := make(chan struct{})
	done := make(chan struct{})
	proxy.activeRequests[1] = egressRequest{
		registration: registration,
		cancel:       func() { close(canceled) },
		done:         done,
	}
	proxy.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	err := proxy.unregisterAndCloseTask(ctx, 42, "a")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("undrained connection error = %v, want deadline exceeded", err)
	}
	select {
	case <-canceled:
	default:
		t.Fatal("undrained connection was not canceled")
	}
	if _, registered := proxy.registrations[ip]; registered {
		t.Fatal("task registration remained after close request")
	}
	close(done)
}

func TestHTTPPolicyAuthorizerUsesDedicatedBearerToken(t *testing.T) {
	t.Parallel()
	var got EgressPolicyRequest
	var denied EgressDenyReport
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer policy-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/health":
			_ = json.NewEncoder(w).Encode(map[string]bool{"ready": true})
		case "/authorize":
			if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
				t.Fatal(err)
			}
			_ = json.NewEncoder(w).Encode(EgressPolicyResponse{Allowed: true})
		case "/denied":
			if err := json.NewDecoder(r.Body).Decode(&denied); err != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	authorizer, err := NewHTTPPolicyAuthorizer(server.URL, "policy-token")
	if err != nil {
		t.Fatal(err)
	}
	if err := authorizer.Ready(context.Background()); err != nil {
		t.Fatalf("policy ready: %v", err)
	}
	response, err := authorizer.Authorize(context.Background(), EgressPolicyRequest{TaskID: 9, Host: "target.example.test", Port: 443, Scheme: "https"})
	if err != nil || !response.Allowed {
		t.Fatalf("authorize = %#v, %v", response, err)
	}
	if got.TaskID != 9 || got.Host != "target.example.test" || got.Port != 443 || got.Scheme != "https" {
		t.Fatalf("policy request = %#v", got)
	}
	if err := authorizer.ReportDenied(context.Background(), EgressDenyReport{TaskID: 9, Category: "protected_destination"}); err != nil {
		t.Fatalf("report denied: %v", err)
	}
	if denied.TaskID != 9 || denied.Category != "protected_destination" {
		t.Fatalf("deny report = %#v", denied)
	}
}

func TestEgressControlEndpointsRequireHTTPSOutsideLoopback(t *testing.T) {
	t.Parallel()
	if _, err := NewHTTPPolicyAuthorizer("http://policy.internal:8443", "policy-token"); err == nil {
		t.Fatal("non-loopback HTTP policy endpoint was accepted")
	}
	if _, err := NewEgressAdminClient("http://admin.internal:8443", "admin-token", "supervisor-a"); err == nil {
		t.Fatal("non-loopback HTTP admin endpoint was accepted")
	}
}
