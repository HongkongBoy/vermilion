package sandbox

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

// serveSOCKS keeps non-HTTP TCP tools behind the same task authorization as HTTP.
// Source registration is the identity boundary; task content cannot choose it.
func (p *EgressProxy) serveSOCKS(ctx context.Context, listener net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer workers.Wait()
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		workers.Add(1)
		go func() {
			defer workers.Done()
			p.handleSOCKS(ctx, conn)
		}()
	}
}

func (p *EgressProxy) handleSOCKS(ctx context.Context, client net.Conn) {
	defer client.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stop()
	if err := client.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return
	}
	_, registration, err := p.registrationForRemote(client.RemoteAddr().String())
	if err != nil {
		return
	}
	// Track the connection before authorization so revocation also cancels a
	// blocked handshake or an in-flight policy request.
	if !p.trackSOCKS(client, registration, cancel) {
		return
	}
	defer p.untrackSOCKS(client)
	host, port, err := readSOCKSConnect(client)
	if err != nil {
		return
	}
	address, _, err := p.checkDestinationWithIntentPolicy(ctx, registration.taskID, 0, host, port, "tcp", "", "")
	if err != nil {
		_ = writeSOCKSReply(client, 2)
		return
	}
	dialCtx, stopDial := context.WithTimeout(ctx, 10*time.Second)
	upstream, err := p.dialer.DialContext(dialCtx, "tcp", net.JoinHostPort(address.String(), strconv.Itoa(port)))
	stopDial()
	if err != nil {
		_ = writeSOCKSReply(client, 5)
		return
	}
	defer upstream.Close()
	stopUpstream := context.AfterFunc(ctx, func() { _ = upstream.Close() })
	defer stopUpstream()
	if !p.markSOCKSEstablished(client, registration) {
		_ = writeSOCKSReply(client, 5)
		return
	}
	if err := writeSOCKSReply(client, 0); err != nil {
		return
	}
	if err := client.SetDeadline(time.Time{}); err != nil {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(upstream, client)
		if half, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = half.CloseWrite()
		} else {
			_ = upstream.Close()
		}
	}()
	_, _ = io.Copy(client, upstream)
	_ = client.Close()
	_ = upstream.Close()
	<-done
}

func readSOCKSConnect(conn net.Conn) (string, int, error) {
	var header [2]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return "", 0, err
	}
	if header[0] != 5 || header[1] == 0 {
		return "", 0, errors.New("invalid SOCKS greeting")
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return "", 0, err
	}
	accepted := false
	for _, method := range methods {
		accepted = accepted || method == 0
	}
	if !accepted {
		_, _ = conn.Write([]byte{5, 255})
		return "", 0, errors.New("unsupported SOCKS authentication")
	}
	if _, err := conn.Write([]byte{5, 0}); err != nil {
		return "", 0, err
	}
	var request [4]byte
	if _, err := io.ReadFull(conn, request[:]); err != nil {
		return "", 0, err
	}
	if request[0] != 5 || request[1] != 1 || request[2] != 0 {
		_ = writeSOCKSReply(conn, 7)
		return "", 0, errors.New("only SOCKS CONNECT is supported")
	}
	var host string
	switch request[3] {
	case 1, 4:
		size := net.IPv4len
		if request[3] == 4 {
			size = net.IPv6len
		}
		address := make([]byte, size)
		if _, err := io.ReadFull(conn, address); err != nil {
			return "", 0, err
		}
		host = net.IP(address).String()
	case 3:
		var size [1]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return "", 0, err
		}
		address := make([]byte, int(size[0]))
		if _, err := io.ReadFull(conn, address); err != nil {
			return "", 0, err
		}
		host = string(address)
	default:
		_ = writeSOCKSReply(conn, 8)
		return "", 0, errors.New("unsupported SOCKS address")
	}
	var rawPort [2]byte
	if _, err := io.ReadFull(conn, rawPort[:]); err != nil {
		return "", 0, err
	}
	host, _, err := normalizeEgressHost(host)
	port := int(binary.BigEndian.Uint16(rawPort[:]))
	if err != nil || port == 0 {
		_ = writeSOCKSReply(conn, 8)
		return "", 0, errors.New("invalid SOCKS destination")
	}
	return host, port, nil
}

func writeSOCKSReply(conn net.Conn, status byte) error {
	_, err := conn.Write([]byte{5, status, 0, 1, 0, 0, 0, 0, 0, 0})
	return err
}

type socksConnection struct {
	registration egressRegistration
	cancel       context.CancelFunc
	done         chan struct{}
	established  bool
}

func (p *EgressProxy) trackSOCKS(conn net.Conn, expected egressRegistration, cancel context.CancelFunc) bool {
	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	registration, ok := p.registrations[ip.Unmap()]
	if !ok || registration.holdID != "" || registration != expected {
		return false
	}
	p.socksConnections[conn] = socksConnection{registration: registration, cancel: cancel, done: make(chan struct{})}
	return true
}

func (p *EgressProxy) markSOCKSEstablished(conn net.Conn, expected egressRegistration) bool {
	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	connection, active := p.socksConnections[conn]
	registration, registered := p.registrations[ip.Unmap()]
	if !active || !registered || registration.holdID != "" || connection.registration != expected || registration != expected {
		return false
	}
	connection.established = true
	p.socksConnections[conn] = connection
	return true
}

func (p *EgressProxy) untrackSOCKS(conn net.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if connection, active := p.socksConnections[conn]; active {
		delete(p.socksConnections, conn)
		close(connection.done)
	}
}
