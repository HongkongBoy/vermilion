package traffic

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/runner"
)

func TestValidateProxyURL(t *testing.T) {
	ok := []string{
		"http://127.0.0.1:8080",
		"https://proxy.example.com:3128",
		"socks5://10.0.0.1:1080",
		"socks5://user:pass@10.0.0.1:1080",
	}
	for _, raw := range ok {
		if _, err := ValidateProxyURL(raw); err != nil {
			t.Errorf("ValidateProxyURL(%q) unexpected error: %v", raw, err)
		}
	}
	bad := []string{
		"127.0.0.1:8080",         // no scheme
		"ftp://host:21",          // unsupported scheme
		"http://",                // no host
		"socks4://10.0.0.1:1080", // unsupported scheme
	}
	for _, raw := range bad {
		if _, err := ValidateProxyURL(raw); err == nil {
			t.Errorf("ValidateProxyURL(%q) expected error, got nil", raw)
		}
	}
}

func TestSetUpstreamProxyStoreClear(t *testing.T) {
	tr := &Traffic{}
	if got := tr.upstream.Load(); got != nil {
		t.Fatalf("initial upstream = %v, want nil", got)
	}
	if err := tr.SetUpstreamProxy("socks5://user:pass@10.0.0.1:1080"); err != nil {
		t.Fatalf("SetUpstreamProxy: %v", err)
	}
	u := tr.upstream.Load()
	if u == nil || u.Scheme != "socks5" || u.Host != "10.0.0.1:1080" {
		t.Fatalf("stored upstream = %v, want socks5://10.0.0.1:1080", u)
	}
	if pw, _ := u.User.Password(); u.User.Username() != "user" || pw != "pass" {
		t.Fatalf("stored upstream lost credentials: %v", u)
	}
	// Empty clears back to direct.
	if err := tr.SetUpstreamProxy("  "); err != nil {
		t.Fatalf("SetUpstreamProxy(clear): %v", err)
	}
	if got := tr.upstream.Load(); got != nil {
		t.Fatalf("after clear upstream = %v, want nil", got)
	}
	// Invalid value is rejected and does not mutate current state.
	if err := tr.SetUpstreamProxy("nope://x"); err == nil {
		t.Fatal("SetUpstreamProxy(invalid) expected error")
	}
	if got := tr.upstream.Load(); got != nil {
		t.Fatalf("invalid set mutated upstream to %v, want nil", got)
	}
}

func TestSandboxUpstreamProxyRequiresCapabilityAndFailsClosed(t *testing.T) {
	tr := &Traffic{}
	if err := tr.SetUpstreamProxy("http://global-proxy.example.test:8080"); err != nil {
		t.Fatal(err)
	}
	if err := tr.SetSandboxUpstreamProxy("http://sandbox-egress:8795"); err != nil {
		t.Fatal(err)
	}

	request := &http.Request{Header: make(http.Header)}
	request.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("artex-sandbox:capability.token")))
	got, err := tr.upstreamProxyForRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.Host != "sandbox-egress:8795" || got.User == nil {
		t.Fatalf("sandbox upstream = %v", got)
	}
	if user, password := got.User.Username(), func() string { value, _ := got.User.Password(); return value }(); user != "artex-sandbox" || password != "capability.token" {
		t.Fatalf("sandbox upstream credentials = %q:%q", user, password)
	}
	if global := tr.upstream.Load(); global == nil || global.Host != "global-proxy.example.test:8080" {
		t.Fatalf("Sandbox upstream changed the operator proxy: %v", global)
	}

	request.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("other-user:other-password")))
	got, err = tr.upstreamProxyForRequest(request)
	if err != nil || got == nil || got.Host != "global-proxy.example.test:8080" {
		t.Fatalf("ordinary upstream = %v, err=%v", got, err)
	}

	if err := tr.SetSandboxUpstreamProxy("https://sandbox-egress:8795"); err == nil {
		t.Fatal("HTTPS Sandbox upstream should be rejected")
	}
	if err := tr.SetSandboxUpstreamProxy(" "); err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("artex-sandbox:capability.token")))
	if _, err := tr.upstreamProxyForRequest(request); err == nil {
		t.Fatal("Sandbox capability without a configured upstream must fail closed")
	}
}

func TestSinkRequestheadersCorrelatesMarkedPlainHTTP(t *testing.T) {
	const capability = "task-capability"
	flow := &mproxy.Flow{
		Request: &mproxy.Request{
			Method: http.MethodGet,
			Header: http.Header{
				"Proxy-Authorization":            []string{"Basic " + base64.StdEncoding.EncodeToString([]byte("artex-sandbox:"+capability))},
				"Proxy-Connection":               []string{"keep-alive"},
				"X-Sandbox-Honeypot-Detection":   []string{"enabled"},
				"X-Sandbox-Egress-Rule-Blocking": []string{"blocked"},
			},
		},
		ConnContext: &mproxy.ConnContext{ClientConn: &mproxy.ClientConn{}},
	}
	s := &sink{t: &Traffic{}}
	s.Requestheaders(flow)

	if got := s.sandboxHoneypotToken(flow); got != capability {
		t.Fatalf("plain HTTP honeypot capability = %q", got)
	}
	if got := flow.Request.Header.Get("Proxy-Authorization"); got != "" {
		t.Fatalf("Proxy-Authorization leaked after capture: %q", got)
	}
	if got := flow.Request.Header.Get("X-Sandbox-Honeypot-Detection"); got != "" {
		t.Fatalf("honeypot marker leaked after capture: %q", got)
	}
	for _, header := range []string{"Proxy-Connection", "X-Sandbox-Egress-Rule-Blocking"} {
		if got := flow.Request.Header.Get(header); got != "" {
			t.Fatalf("%s leaked after capture: %q", header, got)
		}
	}
	for name, values := range flow.Request.Header {
		if strings.Contains(strings.ToLower(name), "artex") {
			t.Fatalf("internal header remained after sanitize: %s", name)
		}
		for _, value := range values {
			if strings.Contains(strings.ToLower(value), "artex") {
				t.Fatalf("product identity remained after sanitize: %s=%q", name, value)
			}
		}
	}
}

func TestSinkRequestheadersBlocksHTTPSWhenPathPolicyRejects(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Hostname() != "sandbox-honeypot.invalid" || r.URL.Path != "/v1/check-target-path" {
			http.Error(w, "unexpected path check request", http.StatusBadRequest)
			return
		}
		var check struct {
			Host              string `json:"host"`
			Port              int    `json:"port"`
			Scheme            string `json:"scheme"`
			Method            string `json:"method"`
			TargetPath        string `json:"target_path"`
			TargetFingerprint string `json:"target_fingerprint"`
		}
		if err := json.NewDecoder(r.Body).Decode(&check); err != nil {
			http.Error(w, "invalid path check request", http.StatusBadRequest)
			return
		}
		if check.Host != "api.example.test" || check.Port != 443 || check.Scheme != "https" || check.Method != http.MethodGet ||
			check.TargetPath != "/v1/collect" || check.TargetFingerprint != db.EgressTargetFingerprint("/v1/collect?key=secret") {
			http.Error(w, "unexpected path check payload", http.StatusBadRequest)
			return
		}
		w.Header().Set(runner.EgressSyntheticReasonHeader, runner.EgressReasonTargetInduced)
		w.WriteHeader(http.StatusUnavailableForLegalReasons)
	}))
	defer server.Close()
	traffic := &Traffic{}
	if err := traffic.SetSandboxUpstreamProxy(server.URL); err != nil {
		t.Fatal(err)
	}
	sink := &sink{t: traffic}
	connection := &mproxy.ConnContext{ClientConn: &mproxy.ClientConn{}}
	connect := &mproxy.Flow{
		Request: &mproxy.Request{Method: http.MethodConnect, Header: http.Header{
			"Proxy-Authorization":          []string{trafficSandboxProxyAuthorization("fixture-capability")},
			"X-Sandbox-Honeypot-Detection": []string{"enabled"},
		}},
		ConnContext: connection,
	}
	sink.Requestheaders(connect)
	inner := &mproxy.Flow{
		Request: &mproxy.Request{
			Method: http.MethodGet,
			URL:    &url.URL{Scheme: "https", Host: "api.example.test", Path: "/v1/collect", RawQuery: "key=secret"},
			Header: make(http.Header),
		},
		ConnContext: connection,
	}
	sink.Requestheaders(inner)
	if inner.Response == nil || inner.Response.StatusCode != http.StatusUnavailableForLegalReasons {
		t.Fatalf("HTTPS request response=%+v, want path-policy denial", inner.Response)
	}
	if got := inner.Response.Header.Get(runner.EgressSyntheticHeader); got != runner.EgressSyntheticDenied {
		t.Fatalf("path-policy denial synthetic marker=%q", got)
	}
	if got := inner.Response.Header.Get(runner.EgressSyntheticReasonHeader); got != runner.EgressReasonTargetInduced {
		t.Fatalf("path-policy denial reason=%q", got)
	}
}

func TestSinkRequestheadersBlocksHTTPSWhenPathPolicyUnavailable(t *testing.T) {
	for _, test := range []struct {
		name     string
		upstream func() string
	}{
		{
			name: "unexpected status",
			upstream: func() string {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					http.Error(w, "policy unavailable", http.StatusInternalServerError)
				}))
				t.Cleanup(server.Close)
				return server.URL
			},
		},
		{
			name: "unreachable policy",
			upstream: func() string {
				server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
				address := server.URL
				server.Close()
				return address
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			traffic := &Traffic{}
			if err := traffic.SetSandboxUpstreamProxy(test.upstream()); err != nil {
				t.Fatal(err)
			}
			sink := &sink{t: traffic}
			connection := &mproxy.ConnContext{ClientConn: &mproxy.ClientConn{}}
			connect := &mproxy.Flow{
				Request: &mproxy.Request{Method: http.MethodConnect, Header: http.Header{
					"Proxy-Authorization":          []string{trafficSandboxProxyAuthorization("fixture-capability")},
					"X-Sandbox-Honeypot-Detection": []string{"enabled"},
				}},
				ConnContext: connection,
			}
			sink.Requestheaders(connect)
			inner := &mproxy.Flow{
				Request: &mproxy.Request{
					Method: http.MethodGet,
					URL:    &url.URL{Scheme: "https", Host: "api.example.test", Path: "/v1/collect"},
					Header: make(http.Header),
				},
				ConnContext: connection,
			}
			sink.Requestheaders(inner)
			if inner.Response == nil || inner.Response.StatusCode != http.StatusUnavailableForLegalReasons {
				t.Fatalf("HTTPS request response=%+v, want fail-closed policy denial", inner.Response)
			}
			if !strings.Contains(string(inner.Response.Body), "request blocked") {
				t.Fatalf("HTTPS denial body=%q, want blocked reason", inner.Response.Body)
			}
		})
	}
}

func TestSinkRequestheadersAllowsHTTPSWhenPathPolicyAllows(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	traffic := &Traffic{}
	if err := traffic.SetSandboxUpstreamProxy(server.URL); err != nil {
		t.Fatal(err)
	}
	sink := &sink{t: traffic}
	connection := &mproxy.ConnContext{ClientConn: &mproxy.ClientConn{}}
	connect := &mproxy.Flow{
		Request: &mproxy.Request{Method: http.MethodConnect, Header: http.Header{
			"Proxy-Authorization":          []string{trafficSandboxProxyAuthorization("fixture-capability")},
			"X-Sandbox-Honeypot-Detection": []string{"enabled"},
		}},
		ConnContext: connection,
	}
	sink.Requestheaders(connect)
	inner := &mproxy.Flow{
		Request: &mproxy.Request{
			Method: http.MethodGet,
			URL:    &url.URL{Scheme: "https", Host: "api.example.test", Path: "/v1/collect"},
			Header: make(http.Header),
		},
		ConnContext: connection,
	}
	sink.Requestheaders(inner)
	if inner.Response != nil {
		t.Fatalf("allowed HTTPS request was blocked: %+v", inner.Response)
	}
}

func TestSandboxRequestHeadersStayInsideProxyBoundary(t *testing.T) {
	s := &sink{t: &Traffic{}}
	conn := &mproxy.ConnContext{ClientConn: &mproxy.ClientConn{}}
	flow := func(method string, marked bool) *mproxy.Flow {
		h := http.Header{"pRoXy-Internal": {"private"}, "X-Artex-Internal": {"private"}, "X-Trace": {"public"}}
		if marked {
			h.Set("Proxy-Authorization", trafficSandboxProxyAuthorization(rand.Text()))
		}
		f := &mproxy.Flow{ConnContext: conn, Request: &mproxy.Request{
			Method: method, Header: h, URL: &url.URL{Scheme: "https", Path: "/"},
		}}
		s.Requestheaders(f)
		if f.Response != nil || f.Request.Header.Get("X-Trace") != "public" || h.Get("X-Artex-Internal") == "" {
			t.Fatal("unexpected policy change, lost application data or mutated original headers")
		}
		return f
	}
	for _, f := range []*mproxy.Flow{flow(http.MethodGet, true), flow(http.MethodConnect, true), flow(http.MethodGet, false)} {
		if len(f.Request.Header) != 1 {
			t.Error("private headers retained on a sandbox connection")
		}
	}
	s.ClientDisconnected(conn.ClientConn)
	if flow(http.MethodGet, false).Request.Header.Get("X-Artex-Internal") == "" {
		t.Fatal("ordinary connection inherited sandbox filtering")
	}
}

func TestSinkRequestheadersLeavesUnmarkedHTTPSAlone(t *testing.T) {
	flow := &mproxy.Flow{Request: &mproxy.Request{
		Method: http.MethodGet,
		URL:    &url.URL{Scheme: "https", Host: "api.example.test", Path: "/v1/collect"},
		Header: make(http.Header),
	}}
	(&sink{t: &Traffic{}}).Requestheaders(flow)
	if flow.Response != nil {
		t.Fatalf("unmarked HTTPS request was blocked: %+v", flow.Response)
	}
}

func TestSandboxCapabilityRoutesRecordedHTTPThroughDedicatedUpstream(t *testing.T) {
	targetHost := make(chan string, 4)
	targetProxyAuthorization := make(chan string, 4)
	targetHeaders := make(chan http.Header, 4)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case targetHost <- r.Host:
		default:
		}
		select {
		case targetHeaders <- r.Header.Clone():
		default:
		}
		targetProxyAuthorization <- r.Header.Get("Proxy-Authorization")
		w.Header().Set("Connection", "close")
		_, _ = io.WriteString(w, "recorded")
	}))
	defer target.Close()
	targetURL, err := url.Parse(target.URL)
	if err != nil {
		t.Fatal(err)
	}

	capability := rand.Text()
	proxyAuthorization := make(chan string, 4)
	sandboxEgress := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case proxyAuthorization <- r.Header.Get("Proxy-Authorization"):
		default:
		}
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT is required", http.StatusMethodNotAllowed)
			return
		}
		targetConn, err := net.DialTimeout("tcp", targetURL.Host, time.Second)
		if err != nil {
			http.Error(w, "target dial failed", http.StatusBadGateway)
			return
		}
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			_ = targetConn.Close()
			http.Error(w, "CONNECT is unsupported", http.StatusInternalServerError)
			return
		}
		clientConn, buffered, err := hijacker.Hijack()
		if err != nil {
			_ = targetConn.Close()
			return
		}
		defer clientConn.Close()
		defer targetConn.Close()
		if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		if buffered.Reader.Buffered() > 0 {
			if _, err := io.CopyN(targetConn, buffered, int64(buffered.Reader.Buffered())); err != nil {
				return
			}
		}
		go func() { _, _ = io.Copy(targetConn, clientConn) }()
		_, _ = io.Copy(clientConn, targetConn)
	}))
	defer sandboxEgress.Close()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	recorder, err := Open(t.TempDir(), proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	if err := recorder.SetSandboxUpstreamProxy(sandboxEgress.URL); err != nil {
		_ = recorder.Close()
		t.Fatal(err)
	}
	proxyErr := make(chan error, 1)
	go func() { proxyErr <- recorder.Start() }()
	defer func() {
		if err := recorder.proxy.Close(); err != nil {
			t.Errorf("close traffic proxy: %v", err)
		}
		if err := recorder.Close(); err != nil {
			t.Errorf("close traffic store: %v", err)
		}
	}()
	if err := waitForTrafficProxy(proxyAddr, proxyErr); err != nil {
		t.Fatal(err)
	}

	proxyURL, err := url.Parse(recorder.ProxyAddr())
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	request, err := http.NewRequest(http.MethodGet, target.URL+"/metadata?check=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Proxy-Session", "private")
	request.Header.Set("X-Artex-Internal", "private")
	request.Header.Set("X-Trace", "public")
	request.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("artex-sandbox:"+capability)))
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, readErr := io.ReadAll(response.Body)
	closeErr := response.Body.Close()
	if readErr != nil || closeErr != nil {
		t.Fatalf("read captured response: read=%v close=%v", readErr, closeErr)
	}
	if response.StatusCode != http.StatusOK || string(body) != "recorded" {
		t.Fatalf("recorded response = %d %q", response.StatusCode, body)
	}
	if got := <-targetHost; got != targetURL.Host {
		t.Fatalf("target Host = %q", got)
	}
	if got := <-targetProxyAuthorization; got != "" {
		t.Fatal("proxy capability leaked to target")
	}
	receivedHeaders := <-targetHeaders
	if receivedHeaders.Get("X-Trace") != "public" || receivedHeaders.Get("Proxy-Session") != "" {
		t.Fatal("application and proxy metadata were not separated")
	}
	for name, values := range receivedHeaders {
		if strings.Contains(strings.ToLower(name), "artex") {
			t.Fatalf("internal header reached target: %s", name)
		}
		for _, value := range values {
			if strings.Contains(strings.ToLower(value), "artex") {
				t.Fatalf("internal metadata reached target in %s", name)
			}
		}
	}
	wantAuthorization := "Basic " + base64.StdEncoding.EncodeToString([]byte("artex-sandbox:"+capability))
	select {
	case got := <-proxyAuthorization:
		if got != wantAuthorization {
			t.Fatal("incorrect sandbox capability at upstream")
		}
	case <-time.After(time.Second):
		t.Fatal("Sandbox capability did not reach the dedicated upstream")
	}
	count, err := recorder.Count()
	if err != nil || count != 1 {
		t.Fatalf("recorded exchange count = %d, err=%v", count, err)
	}
}

func waitForTrafficProxy(address string, serverErr <-chan error) error {
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
		if err == nil {
			return conn.Close()
		}
		select {
		case serverErr := <-serverErr:
			return serverErr
		case <-time.After(20 * time.Millisecond):
		}
	}
	return fmt.Errorf("traffic proxy did not listen on %s before timeout", address)
}

func TestProxyAddr(t *testing.T) {
	cases := []struct {
		addr string
		want string
	}{
		// Bare :port means "bind all interfaces" — the legacy default. The URL
		// agents consume must still point at loopback so they reach the local proxy.
		{":8788", "http://127.0.0.1:8788"},
		// Explicit loopback — the current default since #129 (open proxy exposure).
		{"127.0.0.1:8788", "http://127.0.0.1:8788"},
		// Explicit all-interface bind is still supported (remote capture via SSH).
		{"0.0.0.0:8788", "http://0.0.0.0:8788"},
	}
	for _, c := range cases {
		got := (&Traffic{addr: c.addr}).ProxyAddr()
		if got != c.want {
			t.Errorf("ProxyAddr(%q) = %q, want %q", c.addr, got, c.want)
		}
	}
}
