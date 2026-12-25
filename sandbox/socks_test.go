package sandbox

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

type socksTestConn struct{ net.Conn }

func (socksTestConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 12345}
}

func socksTestClient(t *testing.T, proxy *EgressProxy) net.Conn {
	t.Helper()
	client, server := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		proxy.handleSOCKS(ctx, socksTestConn{server})
	}()
	t.Cleanup(func() {
		cancel()
		_ = client.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("SOCKS handler did not stop")
		}
	})
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	return client
}

func socksTestConnect(t *testing.T, conn net.Conn, host string, command byte) byte {
	t.Helper()
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var greeting [2]byte
	if _, err := io.ReadFull(conn, greeting[:]); err != nil || greeting != [2]byte{5, 0} {
		t.Fatalf("SOCKS greeting = %v, err=%v", greeting, err)
	}
	request := append([]byte{5, command, 0, 3, byte(len(host))}, []byte(host)...)
	request = binary.BigEndian.AppendUint16(request, 2222)
	if command != 1 {
		request = request[:4]
	}
	if _, err := conn.Write(request); err != nil {
		t.Fatal(err)
	}
	var reply [10]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		t.Fatal(err)
	}
	return reply[1]
}

func TestSOCKSConnectPinsDestinationAndKeepsEstablishedTunnelAfterRevocation(t *testing.T) {
	policy := &fakeEgressPolicy{response: EgressPolicyResponse{Allowed: true}}
	proxy := newTestEgressProxy(t, policy)
	proxy.registrations[netip.MustParseAddr("192.0.2.10")] = egressRegistration{taskID: 42, supervisor: "test"}
	proxy.dialer = &fakeEgressDialer{serve: func(conn net.Conn) { _, _ = io.Copy(conn, conn) }}
	client := socksTestClient(t, proxy)
	if status := socksTestConnect(t, client, "allowed.example.test", 1); status != 0 {
		t.Fatalf("CONNECT status=%d", status)
	}
	if _, err := client.Write([]byte("probe")); err != nil {
		t.Fatal(err)
	}
	var response [5]byte
	if _, err := io.ReadFull(client, response[:]); err != nil || string(response[:]) != "probe" {
		t.Fatalf("TCP response=%q err=%v", response, err)
	}
	dialer := proxy.dialer.(*fakeEgressDialer)
	dialer.mu.Lock()
	address := dialer.address
	dialer.mu.Unlock()
	if address != "tcp:192.0.2.20:2222" {
		t.Fatalf("dialed %q", address)
	}
	policy.mu.Lock()
	request := policy.requests[0]
	policy.mu.Unlock()
	if request.TaskID != 42 || request.Scheme != "tcp" || request.Port != 2222 || request.Host != "allowed.example.test" {
		t.Fatalf("policy request=%#v", request)
	}
	proxy.removeTask(99, "test")
	if _, err := client.Write([]byte("probe")); err != nil {
		t.Fatalf("another task's revocation closed this connection: %v", err)
	}
	if _, err := io.ReadFull(client, response[:]); err != nil {
		t.Fatal(err)
	}
	proxy.removeTask(42, "test")
	if _, err := client.Write([]byte("probe")); err != nil {
		t.Fatalf("revocation closed an established TCP tunnel: %v", err)
	}
	if _, err := io.ReadFull(client, response[:]); err != nil || string(response[:]) != "probe" {
		t.Fatalf("post-revocation TCP response=%q err=%v", response, err)
	}
}

func TestSOCKSUnregisterAndCloseClosesEstablishedTunnel(t *testing.T) {
	proxy := newTestEgressProxy(t, &fakeEgressPolicy{response: EgressPolicyResponse{Allowed: true}})
	proxy.registrations[netip.MustParseAddr("192.0.2.10")] = egressRegistration{taskID: 42, supervisor: "test"}
	proxy.dialer = &fakeEgressDialer{serve: func(conn net.Conn) { _, _ = io.Copy(conn, conn) }}
	client := socksTestClient(t, proxy)
	if status := socksTestConnect(t, client, "allowed.example.test", 1); status != 0 {
		t.Fatalf("CONNECT status=%d", status)
	}
	if _, err := client.Write([]byte("before")); err != nil {
		t.Fatal(err)
	}
	var response [6]byte
	if _, err := io.ReadFull(client, response[:]); err != nil || string(response[:]) != "before" {
		t.Fatalf("pre-close tunnel response=%q err=%v", response, err)
	}

	unregisterAndCloseEgressTask(t, proxy, 42, "test")
	if _, err := client.Read(response[:]); err == nil {
		t.Fatal("SOCKS tunnel remained open after unregister-and-close")
	}
	proxy.mu.RLock()
	active := len(proxy.socksConnections)
	proxy.mu.RUnlock()
	if active != 0 {
		t.Fatalf("SOCKS connections after close = %d, want 0", active)
	}
}

func TestSOCKSDeniesBeforeDial(t *testing.T) {
	for _, test := range []struct {
		name    string
		host    string
		allow   bool
		command byte
		status  byte
	}{
		{"scope", "allowed.example.test", false, 1, 2},
		{"protected", "protected.example.test", true, 1, 2},
		{"udp", "allowed.example.test", true, 3, 7},
		{"bind", "allowed.example.test", true, 2, 7},
	} {
		t.Run(test.name, func(t *testing.T) {
			policy := &fakeEgressPolicy{response: EgressPolicyResponse{Allowed: test.allow}}
			proxy := newTestEgressProxy(t, policy)
			proxy.registrations[netip.MustParseAddr("192.0.2.10")] = egressRegistration{taskID: 42, supervisor: "test"}
			dialer := &fakeEgressDialer{}
			proxy.dialer = dialer
			if status := socksTestConnect(t, socksTestClient(t, proxy), test.host, test.command); status != test.status {
				t.Fatalf("status=%d want=%d", status, test.status)
			}
			dialer.mu.Lock()
			defer dialer.mu.Unlock()
			if dialer.calls != 0 {
				t.Fatal("denied request reached dialer")
			}
		})
	}
}

func TestSOCKSRejectsUnregisteredSource(t *testing.T) {
	proxy := newTestEgressProxy(t, &fakeEgressPolicy{})
	client := socksTestClient(t, proxy)
	var response [1]byte
	if _, err := client.Read(response[:]); err == nil {
		t.Fatal("unregistered source accepted")
	}
}

func TestSOCKSRejectsReplacedRegistration(t *testing.T) {
	proxy := newTestEgressProxy(t, &fakeEgressPolicy{})
	ip := netip.MustParseAddr("192.0.2.10")
	old := egressRegistration{taskID: 42, supervisor: "test", generation: 1}
	proxy.registrations[ip] = egressRegistration{taskID: 42, supervisor: "test", generation: 2}
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if proxy.trackSOCKS(socksTestConn{server}, old, cancel) {
		t.Fatal("SOCKS connection accepted a replaced registration")
	}
	if ctx.Err() != nil {
		t.Fatal("rejected registration cancelled the caller")
	}
}
