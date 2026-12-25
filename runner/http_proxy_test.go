package runner

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRunnerProxyServerNameForIPTargets(t *testing.T) {
	tests := []struct {
		name string
		host string
	}{
		{name: "IPv4", host: "192.0.2.10"},
		{name: "IPv6", host: "2001:db8::10"},
	}

	seen := make(map[string]struct{}, len(tests))
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := runnerProxyServerName(test.host)
			if !strings.HasPrefix(got, "ip-") || !strings.HasSuffix(got, ".invalid") || strings.Contains(got, "artex") {
				t.Fatalf("runnerProxyServerName(%q) = %q, want an internal DNS name", test.host, got)
			}
			if got == test.host || got != runnerProxyServerName(test.host) {
				t.Fatalf("runnerProxyServerName(%q) = %q, want a stable name distinct from the IP", test.host, got)
			}
			if _, exists := seen[got]; exists {
				t.Fatalf("runnerProxyServerName(%q) collides with another IP target", test.host)
			}
			seen[got] = struct{}{}
		})
	}
	if got := runnerProxyServerName("example.test"); got != "" {
		t.Fatalf("runnerProxyServerName(domain) = %q, want no override", got)
	}
}

func TestRunnerHTTPRejectsEgressSyntheticResponses(t *testing.T) {
	for _, test := range []struct {
		name   string
		marker string
		reason string
		body   string
		status int
		want   string
	}{
		{name: "denied", marker: EgressSyntheticDenied, status: http.StatusForbidden, body: "sandbox egress denied", want: "沙箱出口拒绝"},
		{name: "target scope", marker: EgressSyntheticDenied, reason: EgressReasonTargetScope, status: http.StatusForbidden, body: "sandbox egress denied", want: "目标不在任务授权范围"},
		{name: "dns reason", marker: EgressSyntheticDenied, reason: EgressReasonDestinationUnresolved, status: http.StatusBadGateway, body: "sandbox egress denied", want: "无法解析目标域名"},
		{name: "dns legacy body", marker: EgressSyntheticDenied, status: http.StatusBadGateway, body: "sandbox egress: destination name could not be resolved (DNS)", want: "无法解析目标域名"},
		{name: "unknown reason", marker: EgressSyntheticDenied, reason: "synthetic-untrusted", status: http.StatusForbidden, body: "sandbox egress denied", want: "请求被沙箱出口拒绝"},
		{name: "isolated", marker: EgressSyntheticIsolated, status: http.StatusUnavailableForLegalReasons, body: "isolated", want: "反蜜罐隔离"},
	} {
		t.Run(test.name, func(t *testing.T) {
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set(EgressSyntheticHeader, test.marker)
				if test.reason != "" {
					w.Header().Set(EgressSyntheticReasonHeader, test.reason)
				}
				http.Error(w, test.body, test.status)
			}))
			defer proxy.Close()
			server := &Server{proxyAddr: proxy.URL}
			response := server.runHTTP(context.Background(), HTTPRequest{Method: "GET", URL: "http://target.example.test/"})
			if !response.IsError || response.Status != 0 || response.Body != "" {
				t.Fatalf("synthetic egress response was recorded as target observation: %+v", response)
			}
			if !strings.Contains(response.Error, test.want) {
				t.Fatalf("error=%q, want %q", response.Error, test.want)
			}
			if response.HoneypotSignal != nil || len(response.HoneypotSignals) != 0 || response.HoneypotEvidence != nil {
				t.Fatalf("synthetic egress response carried honeypot evidence: %+v", response)
			}
		})
	}
}

func TestRunnerHTTPSProxyConnectReportsEgressClassification(t *testing.T) {
	for _, test := range []struct {
		name   string
		reason string
		want   string
	}{
		{name: "dns", reason: EgressReasonDestinationUnresolved, want: "无法解析目标域名"},
		{name: "target scope", reason: EgressReasonTargetScope, want: "目标不在任务授权范围"},
		{name: "generic", reason: "", want: "请求被沙箱出口拒绝"},
	} {
		t.Run(test.name, func(t *testing.T) {
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodConnect {
					t.Errorf("proxy method=%q, want CONNECT", r.Method)
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				w.Header().Set(EgressSyntheticHeader, EgressSyntheticDenied)
				if test.reason != "" {
					w.Header().Set(EgressSyntheticReasonHeader, test.reason)
				}
				http.Error(w, "sandbox egress denied", http.StatusForbidden)
			}))
			defer proxy.Close()
			server := &Server{proxyAddr: proxy.URL}
			response := server.runHTTP(context.Background(), HTTPRequest{Method: "GET", URL: "https://target.example.test/"})
			if !response.IsError || !strings.Contains(response.Error, test.want) {
				t.Fatalf("error=%q, want %q", response.Error, test.want)
			}
		})
	}
}

func TestRunnerOnlyForwardsEgressCapabilityToConfiguredSandboxProxy(t *testing.T) {
	for _, test := range []struct {
		name    string
		enabled bool
		want    string
	}{
		{name: "ordinary proxy", enabled: false, want: ""},
		{name: "sandbox proxy", enabled: true, want: "signed-egress-capability"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := ""
			var headers http.Header
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = r.Header.Get(EgressCapabilityHeader)
				headers = r.Header.Clone()
				w.WriteHeader(http.StatusNoContent)
			}))
			defer proxy.Close()
			server := &Server{proxyAddr: proxy.URL, egressCapabilityProxy: test.enabled}
			response := server.runHTTP(context.Background(), HTTPRequest{
				Method: "GET", URL: "http://target.example.test/", EgressCapability: "signed-egress-capability",
			})
			if response.IsError || response.Status != http.StatusNoContent {
				t.Fatalf("response = %+v", response)
			}
			if got != test.want {
				t.Fatalf("proxy egress capability = %q, want %q", got, test.want)
			}
			for name, values := range headers {
				if strings.EqualFold(name, EgressCapabilityHeader) {
					if !test.enabled {
						t.Fatalf("ordinary proxy received egress capability header: %q", values)
					}
					continue
				}
				if strings.Contains(strings.ToLower(name), "artex") {
					t.Fatalf("internal header reached proxy: %s", name)
				}
				for _, value := range values {
					if strings.Contains(strings.ToLower(value), "artex") {
						t.Fatalf("product identity reached proxy: %s=%q", name, value)
					}
				}
			}
		})
	}
}

func TestRunnerHTTPUsesNeutralDefaultUserAgent(t *testing.T) {
	for _, test := range []struct {
		name    string
		headers map[string]string
		want    string
	}{
		{name: "default", headers: nil, want: DefaultTargetUserAgent},
		{name: "caller supplied", headers: map[string]string{"User-Agent": "custom-agent/1.0"}, want: "custom-agent/1.0"},
		{name: "empty caller supplied", headers: map[string]string{"User-Agent": ""}, want: ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := "unset"
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = r.Header.Get("User-Agent")
				w.WriteHeader(http.StatusNoContent)
			}))
			defer proxy.Close()
			server := &Server{proxyAddr: proxy.URL}
			response := server.runHTTP(context.Background(), HTTPRequest{
				Method: "GET", URL: "http://target.example.test/", Headers: test.headers,
			})
			if response.IsError || response.Status != http.StatusNoContent {
				t.Fatalf("response = %+v", response)
			}
			if got != test.want {
				t.Fatalf("User-Agent = %q, want %q", got, test.want)
			}
			if strings.Contains(strings.ToLower(got), "artex") {
				t.Fatalf("User-Agent exposes product identity: %q", got)
			}
		})
	}
}

func TestRunnerHTTPSProbeReadsSelfSignedServiceThroughSignedEgress(t *testing.T) {
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "<title>local service</title>")
	}))
	target.Config.ErrorLog = log.New(io.Discard, "", 0)
	t.Cleanup(target.Close)

	egressCapability := "signed-egress-capability"
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			t.Errorf("proxy method=%q, want CONNECT", r.Method)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if got := r.Header.Get(EgressCapabilityHeader); got != egressCapability {
			t.Errorf("proxy egress capability=%q, want signed value", got)
		}
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			t.Error("proxy response writer does not support CONNECT")
			return
		}
		clientConn, buffered, err := hijacker.Hijack()
		if err != nil {
			t.Errorf("hijack CONNECT: %v", err)
			return
		}
		upstream, err := net.Dial("tcp", r.Host)
		if err != nil {
			_ = clientConn.Close()
			t.Errorf("dial local TLS service: %v", err)
			return
		}
		if _, err := fmt.Fprint(buffered, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			_ = clientConn.Close()
			_ = upstream.Close()
			t.Errorf("write CONNECT response: %v", err)
			return
		}
		if err := buffered.Flush(); err != nil {
			_ = clientConn.Close()
			_ = upstream.Close()
			t.Errorf("flush CONNECT response: %v", err)
			return
		}
		go func() {
			_, _ = io.Copy(upstream, clientConn)
			_ = upstream.Close()
		}()
		go func() {
			_, _ = io.Copy(clientConn, upstream)
			_ = clientConn.Close()
			_ = upstream.Close()
		}()
	}))
	t.Cleanup(proxy.Close)

	server := &Server{proxyAddr: proxy.URL, egressCapabilityProxy: true}
	request := HTTPRequest{
		Method: http.MethodGet, URL: target.URL + "/", EgressCapability: egressCapability,
		CaptureHoneypotEvidence: true,
	}
	verifiedResponse := server.runHTTP(context.Background(), request)
	if !verifiedResponse.IsError {
		t.Fatalf("self-signed target unexpectedly passed normal certificate verification: %+v", verifiedResponse)
	}
	request.AllowInvalidTLSCert = true
	response := server.runHTTP(context.Background(), request)
	if response.IsError || response.Status != http.StatusOK || response.HoneypotEvidence == nil ||
		string(response.HoneypotEvidence.Body) != "<title>local service</title>" {
		t.Fatalf("signed self-signed HTTPS observation response=%+v", response)
	}
}
