package runner

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	maxTCPProbeResponseBytes = 8 << 10
	// TCPConnectOnlyHeader selects the no-payload connection path at the Sandbox egress boundary.
	TCPConnectOnlyHeader = "X-Artex-TCP-Connect-Only"
	// TCPConnectStatusHeader carries a fixed outcome from the Sandbox egress boundary.
	TCPConnectStatusHeader = "X-Artex-TCP-Connect-Status"
)

// ProbeRequest describes one bounded, read-only observation of an authorized
// TCP service. The capability binds the destination and probe mode.
type ProbeRequest struct {
	Capability          string `json:"capability"`
	EgressCapability    string `json:"egress_capability"`
	Host                string `json:"host"`
	Port                int    `json:"port"`
	ApplicationProtocol string `json:"application_protocol,omitempty"`
	Kind                string `json:"kind"`
	TimeoutMS           int    `json:"timeout_ms"`
}

type ProbeTLSInfo struct {
	Version           string   `json:"version"`
	CipherSuite       string   `json:"cipher_suite,omitempty"`
	ALPN              string   `json:"alpn,omitempty"`
	Subject           string   `json:"subject,omitempty"`
	Issuer            string   `json:"issuer,omitempty"`
	DNSNames          []string `json:"dns_names,omitempty"`
	NotBefore         string   `json:"not_before,omitempty"`
	NotAfter          string   `json:"not_after,omitempty"`
	SHA256Fingerprint string   `json:"sha256_fingerprint,omitempty"`
}

type ProbeResponse struct {
	Kind                   string          `json:"kind"`
	ConnectStatus          string          `json:"connect_status,omitempty"`
	Data                   []byte          `json:"data,omitempty"`
	Truncated              bool            `json:"truncated,omitempty"`
	ResponsePhase          string          `json:"response_phase,omitempty"`
	ResponseTermination    string          `json:"response_termination,omitempty"`
	Timing                 *ProbeTiming    `json:"timing,omitempty"`
	TLS                    *ProbeTLSInfo   `json:"tls,omitempty"`
	ApplicationRequestSent *bool           `json:"application_request_sent,omitempty"`
	IsError                bool            `json:"is_error"`
	Error                  string          `json:"error,omitempty"`
	IntegrityEvent         *IntegrityEvent `json:"integrity_event,omitempty"`
}

type sandboxConnectError struct {
	connectStatus string
}

func (e *sandboxConnectError) Error() string { return "Sandbox CONNECT rejected" }

func connectFailureStatus(ctx context.Context, err error) string {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) || isNetworkTimeout(err) {
		return "timeout"
	}
	var connectErr *sandboxConnectError
	if errors.As(err, &connectErr) {
		switch connectErr.connectStatus {
		case "closed", "filtered", "timeout":
			return connectErr.connectStatus
		}
	}
	return "unknown"
}

func boolPointer(value bool) *bool { return &value }

func normalizeProbeRequest(request ProbeRequest) (ProbeRequest, error) {
	egress, err := NewEgressRequest(request.Host, request.Port, "https")
	if err != nil {
		return ProbeRequest{}, err
	}
	request.Host = egress.Host
	request.Port = egress.Port
	request.Kind = strings.ToLower(strings.TrimSpace(request.Kind))
	request.ApplicationProtocol = strings.ToLower(strings.TrimSpace(request.ApplicationProtocol))
	if request.Kind == "" {
		request.Kind = "auto"
	}
	switch request.Kind {
	case "auto", "banner", "tls", "application", "connect":
	default:
		return ProbeRequest{}, fmt.Errorf("TCP probe kind is invalid")
	}
	if !validProbeApplicationProtocol(request.ApplicationProtocol) {
		return ProbeRequest{}, fmt.Errorf("TCP probe application protocol is invalid")
	}
	if request.Kind == "connect" && request.ApplicationProtocol != "" {
		return ProbeRequest{}, fmt.Errorf("connect-only TCP probe cannot select an application protocol")
	}
	if request.Kind == "application" {
		if _, ok, err := applicationProbeRequest(request.ApplicationProtocol); err != nil {
			return ProbeRequest{}, fmt.Errorf("build TCP application probe: %w", err)
		} else if !ok {
			return ProbeRequest{}, fmt.Errorf("TCP application probe template is unavailable")
		}
	}
	if request.TimeoutMS < 0 || request.TimeoutMS > 8000 {
		return ProbeRequest{}, fmt.Errorf("TCP probe timeout is invalid")
	}
	return request, nil
}

func probeRequestHash(request ProbeRequest) (string, error) {
	normalized, err := normalizeProbeRequest(request)
	if err != nil {
		return "", err
	}
	return requestHash(struct {
		EgressCapability    string `json:"egress_capability"`
		Host                string `json:"host"`
		Port                int    `json:"port"`
		ApplicationProtocol string `json:"application_protocol,omitempty"`
		Kind                string `json:"kind"`
		TimeoutMS           int    `json:"timeout_ms"`
	}{normalized.EgressCapability, normalized.Host, normalized.Port, normalized.ApplicationProtocol, normalized.Kind, normalized.TimeoutMS})
}

func validProbeApplicationProtocol(protocol string) bool {
	switch protocol {
	case "", "redis", "mysql", "postgresql", "mongodb", "mssql", "ssh", "smtp", "ftp", "telnet", "dns", "ldap", "amqp", "memcached", "kafka", "mqtt", "rdp", "smb":
		return true
	default:
		return false
	}
}

// SupportedApplicationProbeProtocols returns the bounded read-only templates
// available to an agent when passive evidence is inconclusive.
func SupportedApplicationProbeProtocols() []string {
	return []string{"amqp", "dns", "kafka", "ldap", "memcached", "mongodb", "mssql", "mqtt", "postgresql", "rdp", "redis", "smb"}
}

func (s *Server) tcpProbe(w http.ResponseWriter, r *http.Request) {
	var request ProbeRequest
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		httpError(w, "invalid TCP probe request", http.StatusBadRequest)
		return
	}
	claim, err := verifyCapability(s.publicKey, request.Capability, time.Now())
	if err != nil || claim.Operation != operationProbe {
		httpError(w, "invalid TCP probe capability", http.StatusUnauthorized)
		return
	}
	normalized, err := normalizeProbeRequest(request)
	if err != nil {
		httpError(w, "invalid TCP probe request", http.StatusBadRequest)
		return
	}
	requestHash, err := probeRequestHash(request)
	if err != nil || !capabilityBindsRequest(claim, requestHash) {
		httpError(w, "invalid TCP probe capability", http.StatusUnauthorized)
		return
	}
	if !s.consume(claim, time.Now()) {
		httpError(w, "runner capability already used or revoked", http.StatusConflict)
		return
	}
	if event := s.integrityEvent(); event != nil {
		writeProbeResponse(w, ProbeResponse{
			Kind: normalized.Kind, IsError: true, Error: "runner integrity check failed", IntegrityEvent: event,
		})
		return
	}
	requestCtx, cancel := context.WithTimeout(r.Context(), probeTimeout(normalized.TimeoutMS))
	active := &activeHTTPRequest{cancel: cancel}
	if !s.trackHTTP(claim, active) {
		cancel()
		httpError(w, "runner task has been revoked", http.StatusConflict)
		return
	}
	defer func() {
		cancel()
		s.untrackHTTP(claim.TaskID, active)
	}()
	writeProbeResponse(w, s.runTCPProbe(requestCtx, normalized))
}

func (s *Server) runTCPProbe(ctx context.Context, request ProbeRequest) ProbeResponse {
	startedAt := time.Now()
	conn, err := s.dialEgressTunnel(ctx, request)
	if err != nil {
		elapsed := time.Since(startedAt).Milliseconds()
		connectStatus := ""
		if request.Kind == "connect" {
			connectStatus = connectFailureStatus(ctx, err)
		}
		return ProbeResponse{
			Kind: request.Kind, ApplicationRequestSent: boolPointer(false), IsError: true, Error: "任务出口隧道连接失败",
			ConnectStatus: connectStatus,
			Timing:        &ProbeTiming{EgressTunnelMS: elapsed, ProbeTotalMS: elapsed},
		}
	}
	defer conn.Close()
	return runTCPProbeWithConnection(ctx, conn, request, startedAt, time.Now())
}

func runTCPProbeConnection(ctx context.Context, conn net.Conn, request ProbeRequest) ProbeResponse {
	if request.Kind == "connect" {
		return ProbeResponse{
			Kind: "connect", ConnectStatus: "open", ResponsePhase: "connect", ResponseTermination: "connected",
			ApplicationRequestSent: boolPointer(false),
		}
	}
	if request.Kind == "tls" {
		response := probeTLS(ctx, conn, request.Host)
		response.ApplicationRequestSent = boolPointer(false)
		return response
	}
	if request.Kind == "application" {
		response := probeApplicationProtocol(ctx, conn, request.Host, request.ApplicationProtocol, probeTimeout(request.TimeoutMS))
		response.Kind = "application"
		return response
	}
	window := probeTimeout(request.TimeoutMS) / 6
	if window < 250*time.Millisecond {
		window = 250 * time.Millisecond
	} else if window > 750*time.Millisecond {
		window = 750 * time.Millisecond
	}
	_ = conn.SetReadDeadline(time.Now().Add(window))
	data, readErr := io.ReadAll(io.LimitReader(conn, maxTCPProbeResponseBytes+1))
	if len(data) > maxTCPProbeResponseBytes {
		return ProbeResponse{Kind: "banner", Data: data[:maxTCPProbeResponseBytes], Truncated: true, ResponsePhase: "banner", ResponseTermination: "size_limit", ApplicationRequestSent: boolPointer(false)}
	}
	if len(data) > 0 {
		return ProbeResponse{Kind: "banner", Data: data, ResponsePhase: "banner", ResponseTermination: probeReadTermination(readErr), ApplicationRequestSent: boolPointer(false)}
	}
	readTermination := probeReadTermination(readErr)
	readPhase := "banner"
	if request.Kind == "banner" {
		if readErr != nil && !isNetworkTimeout(readErr) && !errors.Is(readErr, io.EOF) {
			return ProbeResponse{Kind: "banner", ResponsePhase: readPhase, ResponseTermination: readTermination, ApplicationRequestSent: boolPointer(false), IsError: true, Error: "服务响应读取失败"}
		}
		return ProbeResponse{Kind: "banner", ResponsePhase: readPhase, ResponseTermination: readTermination, ApplicationRequestSent: boolPointer(false)}
	}
	applicationRequestSent := boolPointer(false)
	if request.ApplicationProtocol != "" {
		response := probeApplicationProtocol(ctx, conn, request.Host, request.ApplicationProtocol, probeTimeout(request.TimeoutMS))
		if response.ApplicationRequestSent != nil {
			applicationRequestSent = response.ApplicationRequestSent
		}
		if len(response.Data) > 0 || response.TLS != nil || response.IsError {
			return response
		}
		if response.ResponseTermination != "" {
			readTermination = response.ResponseTermination
			readPhase = response.ResponsePhase
		}
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return ProbeResponse{Kind: "tls", ResponsePhase: readPhase, ResponseTermination: readTermination, ApplicationRequestSent: applicationRequestSent, IsError: true, Error: "TLS 探测连接不可用"}
	}
	response := probeTLS(ctx, conn, request.Host)
	response.ApplicationRequestSent = applicationRequestSent
	response.ResponsePhase = readPhase
	response.ResponseTermination = readTermination
	return response
}

func probeReadTermination(err error) string {
	switch {
	case err == nil, errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "peer_closed"
	case isNetworkTimeout(err):
		return "timeout"
	default:
		return "read_error"
	}
}

func probeApplicationProtocol(ctx context.Context, conn net.Conn, host, protocol string, timeout time.Duration) ProbeResponse {
	request, ok, err := applicationProbeRequest(protocol)
	if err != nil {
		return ProbeResponse{Kind: "banner", ResponsePhase: "application_protocol", ApplicationRequestSent: boolPointer(false), IsError: true, Error: "服务协议探测请求生成失败"}
	}
	if !ok {
		return ProbeResponse{}
	}
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return ProbeResponse{Kind: "banner", ApplicationRequestSent: boolPointer(false), IsError: true, Error: "服务探测连接不可用"}
	}
	written, err := conn.Write(request)
	if err != nil {
		return ProbeResponse{Kind: "banner", ApplicationRequestSent: boolPointer(written > 0), IsError: true, Error: "服务协议探测未完成"}
	}
	applicationRequestSent := boolPointer(written > 0)
	if protocol == "postgresql" {
		var response [1]byte
		n, err := io.ReadFull(conn, response[:])
		if err != nil {
			return ProbeResponse{Kind: "banner", Data: response[:n], ResponsePhase: "application_protocol", ResponseTermination: probeReadTermination(err), ApplicationRequestSent: applicationRequestSent}
		}
		if response[0] != 'S' {
			return ProbeResponse{Kind: "banner", Data: response[:], ResponsePhase: "application_protocol", ResponseTermination: "frame_complete", ApplicationRequestSent: applicationRequestSent}
		}
		tlsResponse := probeTLS(ctx, conn, host)
		tlsResponse.Data = response[:]
		tlsResponse.ResponsePhase = "application_protocol"
		tlsResponse.ResponseTermination = "frame_complete"
		tlsResponse.ApplicationRequestSent = applicationRequestSent
		return tlsResponse
	}
	if protocol == "mqtt" {
		var response [4]byte
		n, err := io.ReadFull(conn, response[:])
		if err != nil {
			return ProbeResponse{Kind: "banner", Data: response[:n], ResponsePhase: "application_protocol", ResponseTermination: probeReadTermination(err), ApplicationRequestSent: applicationRequestSent}
		}
		if _, err := conn.Write([]byte{0xe0, 0x00}); err != nil {
			return ProbeResponse{Kind: "banner", Data: response[:], ResponsePhase: "application_protocol", ResponseTermination: "frame_complete", ApplicationRequestSent: applicationRequestSent, IsError: true, Error: "MQTT 探测连接断开失败"}
		}
		return ProbeResponse{Kind: "banner", Data: response[:], ResponsePhase: "application_protocol", ResponseTermination: "frame_complete", ApplicationRequestSent: applicationRequestSent}
	}
	data, err := io.ReadAll(io.LimitReader(conn, maxTCPProbeResponseBytes+1))
	if len(data) > maxTCPProbeResponseBytes {
		return ProbeResponse{Kind: "banner", Data: data[:maxTCPProbeResponseBytes], Truncated: true, ResponsePhase: "application_protocol", ResponseTermination: "size_limit", ApplicationRequestSent: applicationRequestSent}
	}
	readTermination := probeReadTermination(err)
	if len(data) == 0 && err != nil && !isNetworkTimeout(err) && !errors.Is(err, io.EOF) {
		return ProbeResponse{Kind: "banner", ResponsePhase: "application_protocol", ResponseTermination: readTermination, ApplicationRequestSent: applicationRequestSent, IsError: true, Error: "服务协议探测未完成"}
	}
	return ProbeResponse{Kind: "banner", Data: data, ResponsePhase: "application_protocol", ResponseTermination: readTermination, ApplicationRequestSent: applicationRequestSent}
}

func applicationProbeRequest(protocol string) ([]byte, bool, error) {
	switch protocol {
	case "redis":
		return []byte("*1\r\n$4\r\nPING\r\n"), true, nil
	case "memcached":
		return []byte("version\r\n"), true, nil
	case "postgresql":
		return []byte{0, 0, 0, 8, 4, 210, 22, 47}, true, nil
	case "kafka":
		return []byte{0, 0, 0, 10, 0, 18, 0, 0, 0, 1, 0, 0}, true, nil
	case "amqp":
		return []byte("AMQP\x00\x01\x00\x00"), true, nil
	case "mqtt":
		return mqttConnectProbeRequest()
	case "ldap":
		return []byte{0x30, 0x25, 0x02, 0x01, 0x01, 0x63, 0x20, 0x04, 0x00, 0x0a, 0x01, 0x00,
			0x0a, 0x01, 0x00, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x01, 0x01, 0x00,
			0x87, 0x0b, 'o', 'b', 'j', 'e', 'c', 't', 'C', 'l', 'a', 's', 's', 0x30, 0x00}, true, nil
	case "mssql":
		return []byte{0x12, 0x01, 0x00, 0x16, 0x00, 0x00, 0x01, 0x00,
			0x00, 0x00, 0x06, 0x01, 0x00, 0x0c, 0xff,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, true, nil
	case "dns":
		query := []byte{0x41, 0x52, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0,
			7, 'v', 'e', 'r', 's', 'i', 'o', 'n', 4, 'b', 'i', 'n', 'd', 0, 0, 16, 0, 3}
		return append([]byte{byte(len(query) >> 8), byte(len(query))}, query...), true, nil
	case "mongodb":
		return mongoHelloProbeRequest(), true, nil
	case "rdp":
		return []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x01, 0x00, 0x08, 0x00, 0x0b, 0x00, 0x00, 0x00}, true, nil
	case "smb":
		request, err := smb2NegotiateProbeRequest()
		return request, err == nil, err
	default:
		return nil, false, nil
	}
}

func mqttConnectProbeRequest() ([]byte, bool, error) {
	random := make([]byte, 8)
	if _, err := rand.Read(random); err != nil {
		return nil, false, fmt.Errorf("generate MQTT client id: %w", err)
	}
	// A fresh neutral client id avoids a stable cross-target fingerprint and does
	// not expose the platform name to the probed service.
	clientID := []byte("probe-" + hex.EncodeToString(random))
	body := []byte{0x00, 0x04, 'M', 'Q', 'T', 'T', 0x04, 0x02, 0x00, 0x01, byte(len(clientID) >> 8), byte(len(clientID))}
	body = append(body, clientID...)
	if len(body) > 127 {
		return nil, false, fmt.Errorf("MQTT probe request is too large")
	}
	return append([]byte{0x10, byte(len(body))}, body...), true, nil
}

func smb2NegotiateProbeRequest() ([]byte, error) {
	const smb2MessageBytes = 104
	request := make([]byte, 4+smb2MessageBytes)
	clientGUID := make([]byte, 16)
	// A fresh client identity avoids making the probe a stable cross-target fingerprint.
	if _, err := rand.Read(clientGUID); err != nil {
		return nil, fmt.Errorf("generate SMB client GUID: %w", err)
	}
	request[0] = 0
	request[1] = byte(smb2MessageBytes >> 16)
	request[2] = byte(smb2MessageBytes >> 8)
	request[3] = byte(smb2MessageBytes)
	copy(request[4:8], []byte{0xfe, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(request[8:10], 64)
	binary.LittleEndian.PutUint16(request[16:18], 0)
	binary.LittleEndian.PutUint16(request[18:20], 1)
	message := request[4:]
	negotiate := message[64:]
	binary.LittleEndian.PutUint16(negotiate[0:2], 36)
	binary.LittleEndian.PutUint16(negotiate[2:4], 2)
	binary.LittleEndian.PutUint16(negotiate[4:6], 1)
	copy(negotiate[12:28], clientGUID)
	binary.LittleEndian.PutUint16(negotiate[36:38], 0x0202)
	binary.LittleEndian.PutUint16(negotiate[38:40], 0x0210)
	return request, nil
}

func mongoHelloProbeRequest() []byte {
	// The OP_MSG hello command reads server metadata and does not alter database state.
	bson := []byte{35, 0, 0, 0, 0x01, 'h', 'e', 'l', 'l', 'o', 0,
		0, 0, 0, 0, 0, 0, 0xf0, 0x3f, 0x02, '$', 'd', 'b', 0,
		6, 0, 0, 0, 'a', 'd', 'm', 'i', 'n', 0, 0}
	body := make([]byte, 5+len(bson))
	body[4] = 0
	copy(body[5:], bson)
	request := make([]byte, 16+len(body))
	putLittleEndian32(request[0:4], uint32(len(request)))
	putLittleEndian32(request[4:8], 1)
	putLittleEndian32(request[8:12], 0)
	putLittleEndian32(request[12:16], 2013)
	copy(request[16:], body)
	return request
}

func putLittleEndian32(target []byte, value uint32) {
	target[0], target[1], target[2], target[3] = byte(value), byte(value>>8), byte(value>>16), byte(value>>24)
}

func probeTimeout(timeoutMS int) time.Duration {
	if timeoutMS <= 0 {
		return 3 * time.Second
	}
	return time.Duration(timeoutMS) * time.Millisecond
}

func isNetworkTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func probeTLS(ctx context.Context, conn net.Conn, host string) ProbeResponse {
	tlsConn := tls.Client(conn, &tls.Config{MinVersion: tls.VersionTLS10, ServerName: host, InsecureSkipVerify: true}) //nolint:gosec // The certificate is evidence, not a trust decision.
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return ProbeResponse{Kind: "tls", IsError: true, Error: "TLS 握手未完成"}
	}
	state := tlsConn.ConnectionState()
	info := &ProbeTLSInfo{
		Version: tlsVersionName(state.Version), CipherSuite: tls.CipherSuiteName(state.CipherSuite), ALPN: state.NegotiatedProtocol,
	}
	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]
		digest := sha256.Sum256(cert.Raw)
		info.Subject, info.Issuer = cert.Subject.String(), cert.Issuer.String()
		info.DNSNames = append([]string(nil), cert.DNSNames...)
		info.NotBefore, info.NotAfter = cert.NotBefore.UTC().Format(time.RFC3339), cert.NotAfter.UTC().Format(time.RFC3339)
		info.SHA256Fingerprint = hex.EncodeToString(digest[:])
	}
	return ProbeResponse{Kind: "tls", TLS: info}
}

func tlsVersionName(version uint16) string {
	switch version {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return "unknown"
	}
}

func (s *Server) dialEgressTunnel(ctx context.Context, request ProbeRequest) (net.Conn, error) {
	if !s.egressCapabilityProxy || strings.TrimSpace(request.EgressCapability) == "" {
		return nil, errors.New("intent-bound Sandbox egress capability is unavailable")
	}
	proxyURL, err := url.Parse(strings.TrimSpace(s.proxyAddr))
	if err != nil || proxyURL.Host == "" || (proxyURL.Scheme != "http" && proxyURL.Scheme != "https") {
		return nil, errors.New("Runner HTTP egress proxy is unavailable")
	}
	dialer := &net.Dialer{Timeout: probeTimeout(request.TimeoutMS)}
	conn, err := dialer.DialContext(ctx, "tcp", proxyURL.Host)
	if err != nil {
		return nil, err
	}
	if proxyURL.Scheme == "https" {
		tlsConn := tls.Client(conn, &tls.Config{MinVersion: tls.VersionTLS12, ServerName: proxyURL.Hostname()})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = tlsConn
	}
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	authority := net.JoinHostPort(request.Host, strconv.Itoa(request.Port))
	writer := bufio.NewWriter(conn)
	connectOnlyHeader := ""
	if request.Kind == "connect" {
		connectOnlyHeader = TCPConnectOnlyHeader + ": 1\r\n"
	}
	if _, err := fmt.Fprintf(writer, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s: %s\r\n%s\r\n", authority, authority, EgressCapabilityHeader, request.EgressCapability, connectOnlyHeader); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := writer.Flush(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		connectStatus := response.Header.Get(TCPConnectStatusHeader)
		if response.Body != nil {
			_ = response.Body.Close()
		}
		_ = conn.Close()
		return nil, &sandboxConnectError{connectStatus: connectStatus}
	}
	return &bufferedProbeConn{Conn: conn, reader: reader}, nil
}

type bufferedProbeConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedProbeConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

func writeProbeResponse(w http.ResponseWriter, response ProbeResponse) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response)
}
