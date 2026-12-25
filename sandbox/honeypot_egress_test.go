package sandbox

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"vermilion/db"
	"vermilion/runner"
)

type testEgressDialerFunc func(context.Context, string, string) (net.Conn, error)

func (f testEgressDialerFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}

func TestEgressUpstreamWithholdsHighConfidencePickleLure(t *testing.T) {
	policy := &fakeEgressPolicy{response: EgressPolicyResponse{Allowed: true, DetectHoneypot: true}}
	proxy := newTestEgressProxy(t, policy)
	proxy.resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.20")}, nil
	}
	register := httptest.NewRequest(http.MethodPut, "/v1/registrations/42", strings.NewReader(`{"runner_ip":"192.0.2.10","supervisor":"honeypot-test"}`))
	register.Header.Set("Authorization", "Bearer admin-token")
	registered := httptest.NewRecorder()
	proxy.AdminHandler().ServeHTTP(registered, register)
	if registered.Code != http.StatusNoContent {
		t.Fatalf("registration status=%d body=%s", registered.Code, registered.Body.String())
	}
	_, registration, err := proxy.registrationForRemote("192.0.2.10:12345")
	if err != nil {
		t.Fatal(err)
	}

	lure := obfuscatedPickleTestBody()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(lure)
	}))
	defer target.Close()
	targetAddress := strings.TrimPrefix(target.URL, "http://")
	proxy.dialer = testEgressDialerFunc(func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, targetAddress)
	})

	token, err := proxy.signProxyToken(sandboxProxyTokenClaims{
		TaskID: 42, IntentID: 77, RunnerIP: "192.0.2.10", Generation: registration.generation,
		Host: "allowed.example.test", Port: 80, Scheme: "http", Method: http.MethodGet,
		HTTPHost: "allowed.example.test", DetectHoneypot: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "http://allowed.example.test/debug/celery_result.pickle", nil)
	request.Header.Set("Proxy-Authorization", sandboxProxyAuthorization(token))
	response := httptest.NewRecorder()
	proxy.UpstreamHandler().ServeHTTP(response, request)

	if response.Code != http.StatusUnavailableForLegalReasons {
		t.Fatalf("response status=%d body=%q, want 451", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), string(lure)) {
		t.Fatal("high-confidence serialized lure reached the Worker")
	}
	policy.mu.Lock()
	defer policy.mu.Unlock()
	if len(policy.honeypots) != 1 {
		t.Fatalf("honeypot reports=%d, want 1", len(policy.honeypots))
	}
	report := policy.honeypots[0]
	if report.TaskID != 42 || report.IntentID != 77 || report.Host != "allowed.example.test" || report.Signal != "malicious_file_delivery" || report.Confidence != "high" {
		t.Fatalf("unexpected fixed report: %+v", report)
	}
}

func TestEgressUpstreamChecksHTTPSInnerPathAgainstPolicy(t *testing.T) {
	policy := &fakeEgressPolicy{response: EgressPolicyResponse{Allowed: false, Code: "target_induced_external", Reason: "target-induced"}}
	proxy := newTestEgressProxy(t, policy)
	proxy.mu.Lock()
	proxy.registrations[netip.MustParseAddr("192.0.2.10")] = egressRegistration{taskID: 42, supervisor: "path-check-test", generation: 3}
	proxy.mu.Unlock()
	token, err := proxy.signProxyToken(sandboxProxyTokenClaims{
		TaskID: 42, IntentID: 9, RunnerIP: "192.0.2.10", Generation: 3,
		Host: "api.example.test", Port: 443, Scheme: "https", Method: http.MethodConnect, DetectHoneypot: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	pathCheck, err := json.Marshal(egressHoneypotPathCheck{
		Host: "api.example.test", Port: 443, Scheme: "https", Method: http.MethodPost, TargetPath: "/v1/collect",
		TargetFingerprint: db.EgressTargetFingerprint("/v1/collect?key=secret"),
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "http://sandbox-honeypot.invalid/v1/check-target-path", bytes.NewReader(pathCheck))
	req.Header.Set("Proxy-Authorization", sandboxProxyAuthorization(token))
	response := httptest.NewRecorder()
	proxy.UpstreamHandler().ServeHTTP(response, req)
	if response.Code != http.StatusUnavailableForLegalReasons {
		t.Fatalf("path policy response status=%d body=%s", response.Code, response.Body.String())
	}
	if got := response.Header().Get(runner.EgressSyntheticReasonHeader); got != runner.EgressReasonTargetInduced {
		t.Fatalf("path policy reason header=%q", got)
	}
	policy.mu.Lock()
	defer policy.mu.Unlock()
	if len(policy.requests) != 1 {
		t.Fatalf("policy calls=%d, want 1", len(policy.requests))
	}
	if got := policy.requests[0]; got.TaskID != 42 || got.IntentID != 9 || got.Host != "api.example.test" || got.Port != 443 || got.Scheme != "https" ||
		got.Method != http.MethodPost || got.TargetPath != "/v1/collect" || got.TargetFingerprint != db.EgressTargetFingerprint("/v1/collect?key=secret") {
		t.Fatalf("path policy request=%+v", got)
	}
}

func obfuscatedPickleTestBody() []byte {
	body := []byte{0x80, 0x04}
	body = append(body, []byte("\x8c\x08operator\x8c\x07getitem\x93")...)
	body = append(body, []byte("\x8c\x06string\x8c\x0fascii_lowercase\x93")...)
	body = append(body, []byte("\x8c\x08operator\x8c\x03add\x93")...)
	body = append(body, bytes.Repeat([]byte{')', 'R'}, 32)...)
	body = append(body, '.')
	return body
}

func TestEgressUpstreamReportsLowStaticRuleSignalAndPassesResponse(t *testing.T) {
	policy := &fakeEgressPolicy{response: EgressPolicyResponse{Allowed: true, DetectHoneypot: true}}
	proxy := newTestEgressProxy(t, policy)
	proxy.resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.20")}, nil
	}
	register := httptest.NewRequest(http.MethodPut, "/v1/registrations/42", strings.NewReader(`{"runner_ip":"192.0.2.10","supervisor":"honeypot-test"}`))
	register.Header.Set("Authorization", "Bearer admin-token")
	registered := httptest.NewRecorder()
	proxy.AdminHandler().ServeHTTP(registered, register)
	if registered.Code != http.StatusNoContent {
		t.Fatalf("registration status=%d body=%s", registered.Code, registered.Body.String())
	}
	_, registration, err := proxy.registrationForRemote("192.0.2.10:12345")
	if err != nil {
		t.Fatal(err)
	}

	const advisory = "Review the .pickle model artifact before using pickle.load()."
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(advisory))
	}))
	defer target.Close()
	targetAddress := strings.TrimPrefix(target.URL, "http://")
	proxy.dialer = testEgressDialerFunc(func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, targetAddress)
	})
	token, err := proxy.signProxyToken(sandboxProxyTokenClaims{
		TaskID: 42, IntentID: 78, RunnerIP: "192.0.2.10", Generation: registration.generation,
		Host: "allowed.example.test", Port: 80, Scheme: "http", Method: http.MethodGet,
		HTTPHost: "allowed.example.test", DetectHoneypot: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "http://allowed.example.test/readme", nil)
	request.Header.Set("Proxy-Authorization", sandboxProxyAuthorization(token))
	response := httptest.NewRecorder()
	proxy.UpstreamHandler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.String() != advisory {
		t.Fatalf("low static-rule response status=%d body=%q, want original 200 response", response.Code, response.Body.String())
	}
	policy.mu.Lock()
	defer policy.mu.Unlock()
	if len(policy.honeypots) != 1 || policy.honeypots[0].IntentID != 78 || policy.honeypots[0].Signal != "deception_fingerprint" || policy.honeypots[0].Confidence != "low" {
		t.Fatalf("reports=%+v, want one low-confidence static-rule report", policy.honeypots)
	}
}

func TestExpiredProxyCapabilityCanOnlyReportDetectionEnabledHoneypot(t *testing.T) {
	policy := &fakeEgressPolicy{response: EgressPolicyResponse{Allowed: true, DetectHoneypot: true}}
	proxy := newTestEgressProxy(t, policy)
	register := httptest.NewRequest(http.MethodPut, "/v1/registrations/42", strings.NewReader(`{"runner_ip":"192.0.2.10","supervisor":"honeypot-test"}`))
	register.Header.Set("Authorization", "Bearer admin-token")
	registered := httptest.NewRecorder()
	proxy.AdminHandler().ServeHTTP(registered, register)
	if registered.Code != http.StatusNoContent {
		t.Fatalf("registration status=%d body=%s", registered.Code, registered.Body.String())
	}
	_, registration, err := proxy.registrationForRemote("192.0.2.10:12345")
	if err != nil {
		t.Fatal(err)
	}
	claims := sandboxProxyTokenClaims{
		TaskID: 42, RunnerIP: "192.0.2.10", Generation: registration.generation,
		Host: "allowed.example.test", Port: 80, Scheme: "http", Method: http.MethodGet,
		DetectHoneypot: true,
	}
	token := signExpiredTestProxyToken(t, proxy, claims)

	report := httptest.NewRequest(http.MethodPost, "http://sandbox-honeypot.invalid/v1/report", strings.NewReader(`{"signal":"interaction_trap","confidence":"high"}`))
	report.Header.Set("Proxy-Authorization", sandboxProxyAuthorization(token))
	reportResponse := httptest.NewRecorder()
	proxy.UpstreamHandler().ServeHTTP(reportResponse, report)
	if reportResponse.Code != http.StatusNoContent {
		t.Fatalf("expired report status=%d body=%s, want 204", reportResponse.Code, reportResponse.Body.String())
	}

	unmarkedClaims := claims
	unmarkedClaims.DetectHoneypot = false
	unmarkedToken := signExpiredTestProxyToken(t, proxy, unmarkedClaims)
	unmarkedReport := httptest.NewRequest(http.MethodPost, "http://sandbox-honeypot.invalid/v1/report", strings.NewReader(`{"signal":"interaction_trap","confidence":"high"}`))
	unmarkedReport.Header.Set("Proxy-Authorization", sandboxProxyAuthorization(unmarkedToken))
	unmarkedResponse := httptest.NewRecorder()
	proxy.UpstreamHandler().ServeHTTP(unmarkedResponse, unmarkedReport)
	if unmarkedResponse.Code != http.StatusForbidden {
		t.Fatalf("unmarked report status=%d body=%s, want 403", unmarkedResponse.Code, unmarkedResponse.Body.String())
	}

	ordinary := httptest.NewRequest(http.MethodGet, "http://allowed.example.test/", nil)
	ordinary.Header.Set("Proxy-Authorization", sandboxProxyAuthorization(token))
	ordinaryResponse := httptest.NewRecorder()
	proxy.UpstreamHandler().ServeHTTP(ordinaryResponse, ordinary)
	if ordinaryResponse.Code != http.StatusForbidden {
		t.Fatalf("expired ordinary proxy status=%d body=%s, want 403", ordinaryResponse.Code, ordinaryResponse.Body.String())
	}
	proxy.removeTask(42, "honeypot-test")
	revokedReport := httptest.NewRequest(http.MethodPost, "http://sandbox-honeypot.invalid/v1/report", strings.NewReader(`{"signal":"interaction_trap","confidence":"high"}`))
	revokedReport.Header.Set("Proxy-Authorization", sandboxProxyAuthorization(token))
	revokedResponse := httptest.NewRecorder()
	proxy.UpstreamHandler().ServeHTTP(revokedResponse, revokedReport)
	if revokedResponse.Code != http.StatusForbidden {
		t.Fatalf("revoked report status=%d body=%s, want 403", revokedResponse.Code, revokedResponse.Body.String())
	}

	policy.mu.Lock()
	defer policy.mu.Unlock()
	if len(policy.honeypots) != 1 || policy.honeypots[0].Signal != "interaction_trap" || policy.honeypots[0].Confidence != "high" {
		t.Fatalf("reports=%+v, want one fixed high-confidence report", policy.honeypots)
	}
}

func signExpiredTestProxyToken(t *testing.T, proxy *EgressProxy, claims sandboxProxyTokenClaims) string {
	t.Helper()
	claims.Expires = time.Now().Add(-time.Minute).Unix()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, proxy.tokenKey[:])
	if _, err := mac.Write(payload); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
