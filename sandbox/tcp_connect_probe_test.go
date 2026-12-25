package sandbox

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"sync"
	"syscall"
	"testing"

	"vermilion/runner"
)

type tcpConnectProbeDialer struct {
	mu      sync.Mutex
	address string
	calls   int
	err     error
}

func (d *tcpConnectProbeDialer) DialContext(_ context.Context, network, address string) (net.Conn, error) {
	d.mu.Lock()
	d.calls++
	d.address = network + ":" + address
	d.mu.Unlock()
	if d.err != nil {
		return nil, d.err
	}
	client, peer := net.Pipe()
	_ = peer.Close()
	return client, nil
}

func TestRunnerConnectOnlyProbeUsesIntentBoundTCPDial(t *testing.T) {
	tests := []struct {
		name           string
		allowed        bool
		dialErr        error
		wantStatus     string
		wantDialCalls  int
		wantPolicyCall int
	}{
		{name: "open", allowed: true, wantStatus: "open", wantDialCalls: 1, wantPolicyCall: 1},
		{name: "closed", allowed: true, dialErr: syscall.ECONNREFUSED, wantStatus: "closed", wantDialCalls: 1, wantPolicyCall: 1},
		{name: "timeout", allowed: true, dialErr: context.DeadlineExceeded, wantStatus: "timeout", wantDialCalls: 1, wantPolicyCall: 1},
		{name: "denied", wantStatus: "unknown", wantPolicyCall: 1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			base := t.TempDir()
			signer, err := runner.LoadOrCreateSigner(filepath.Join(base, "control", "private.key"), filepath.Join(base, "public", "runner.pub"))
			if err != nil {
				t.Fatal(err)
			}
			verifier, err := runner.LoadVerifier(filepath.Join(base, "public", "runner.pub"))
			if err != nil {
				t.Fatal(err)
			}

			policy := &fakeEgressPolicy{response: EgressPolicyResponse{Allowed: test.allowed}}
			proxy := newTestEgressProxy(t, policy)
			proxy.egressVerifier = verifier
			proxy.registrations[netip.MustParseAddr("127.0.0.1")] = egressRegistration{taskID: 39, generation: 1}
			proxy.registrations[netip.MustParseAddr("::1")] = egressRegistration{taskID: 39, generation: 1}
			dialer := &tcpConnectProbeDialer{err: test.dialErr}
			proxy.dialer = dialer

			egressServer := httptest.NewServer(proxy.DataHandler())
			t.Cleanup(egressServer.Close)
			runnerHandler, err := runner.NewServer(runner.ServerConfig{
				PublicKeyPath:               filepath.Join(base, "public", "runner.pub"),
				Workspace:                   filepath.Join(base, "workspace"),
				ProxyAddr:                   egressServer.URL,
				EnableEgressCapabilityProxy: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			runnerServer := httptest.NewServer(runnerHandler)
			t.Cleanup(runnerServer.Close)
			client, err := runner.NewClient(runnerServer.URL, signer)
			if err != nil {
				t.Fatal(err)
			}

			response, err := client.TCPProbe(context.Background(), 39, 74, runner.ProbeRequest{
				Host: "192.0.2.20", Port: 7443, Kind: "connect", TimeoutMS: 1000,
			})
			if err != nil {
				t.Fatal(err)
			}
			if response.ConnectStatus != test.wantStatus {
				t.Fatalf("connect status=%q want %q; response=%+v", response.ConnectStatus, test.wantStatus, response)
			}
			if response.ApplicationRequestSent == nil || *response.ApplicationRequestSent {
				t.Fatalf("connect-only probe reported application traffic: %+v", response)
			}
			if response.IsError == (test.name == "open") {
				t.Fatalf("probe error flag=%v does not match case %q", response.IsError, test.name)
			}

			dialer.mu.Lock()
			gotCalls, gotAddress := dialer.calls, dialer.address
			dialer.mu.Unlock()
			if gotCalls != test.wantDialCalls {
				t.Fatalf("target dial calls=%d want %d", gotCalls, test.wantDialCalls)
			}
			if test.wantDialCalls > 0 && gotAddress != "tcp:192.0.2.20:7443" {
				t.Fatalf("target dial=%q want exact authorized IP and port", gotAddress)
			}
			if len(policy.requests) != test.wantPolicyCall {
				t.Fatalf("policy authorizations=%d want %d", len(policy.requests), test.wantPolicyCall)
			}
			if test.wantPolicyCall == 1 {
				request := policy.requests[0]
				if request.TaskID != 39 || request.IntentID != 74 || request.Host != "192.0.2.20" || request.Port != 7443 || request.Scheme != "https" {
					t.Fatalf("egress policy did not receive exact task, intent, host, and port: %+v", request)
				}
			}
		})
	}
}

func TestTCPConnectOnlyHeaderRequiresIntentCapability(t *testing.T) {
	proxy := newTestEgressProxy(t, &fakeEgressPolicy{response: EgressPolicyResponse{Allowed: true}})
	proxy.registrations[netip.MustParseAddr("192.0.2.10")] = egressRegistration{taskID: 39, generation: 1}
	dialer := &tcpConnectProbeDialer{}
	proxy.dialer = dialer

	request := httptest.NewRequest(http.MethodConnect, "http://192.0.2.20:7443", nil)
	request.Host = "192.0.2.20:7443"
	request.RemoteAddr = "192.0.2.10:12345"
	request.Header.Set(runner.TCPConnectOnlyHeader, "1")
	response := httptest.NewRecorder()
	proxy.serveData(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("connect-only without intent capability status=%d want %d body=%q", response.Code, http.StatusForbidden, response.Body.String())
	}
	dialer.mu.Lock()
	defer dialer.mu.Unlock()
	if dialer.calls != 0 {
		t.Fatalf("connect-only without intent capability made %d target dials", dialer.calls)
	}
}
