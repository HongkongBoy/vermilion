package runner

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

func TestProbeRequestHashBindsApplicationProtocol(t *testing.T) {
	request := ProbeRequest{Host: "service.example.test", Port: 6379, ApplicationProtocol: "redis", Kind: "auto", TimeoutMS: 3000}
	redisHash, err := probeRequestHash(request)
	if err != nil {
		t.Fatal(err)
	}
	request.ApplicationProtocol = "mqtt"
	mqttHash, err := probeRequestHash(request)
	if err != nil {
		t.Fatal(err)
	}
	if redisHash == mqttHash {
		t.Fatal("probe capability hash must bind the application protocol")
	}
	request.ApplicationProtocol = "arbitrary-protocol"
	if _, err := probeRequestHash(request); err == nil {
		t.Fatal("unsupported application protocol was accepted")
	}
}

func TestConnectProbeRequestIsBoundAndRejectsApplicationProtocol(t *testing.T) {
	request := ProbeRequest{Host: "service.example.test", Port: 6379, Kind: "connect", TimeoutMS: 1000}
	connectHash, err := probeRequestHash(request)
	if err != nil {
		t.Fatal(err)
	}
	request.Kind = "auto"
	autoHash, err := probeRequestHash(request)
	if err != nil {
		t.Fatal(err)
	}
	if connectHash == autoHash {
		t.Fatal("probe capability hash must bind connect-only mode")
	}
	request.Kind = "connect"
	request.ApplicationProtocol = "redis"
	if _, err := normalizeProbeRequest(request); err == nil {
		t.Fatal("connect-only probe accepted an application protocol")
	}
}

func TestRunTCPConnectProbeDoesNotExchangeApplicationData(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	response := runTCPProbeConnection(context.Background(), client, ProbeRequest{Kind: "connect", TimeoutMS: 1000})
	if response.Kind != "connect" || response.ConnectStatus != "open" || response.ResponsePhase != "connect" || response.ResponseTermination != "connected" ||
		response.ApplicationRequestSent == nil || *response.ApplicationRequestSent || len(response.Data) != 0 || response.IsError {
		t.Fatalf("connect-only probe response=%+v", response)
	}
	if err := server.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var request [1]byte
	if count, err := server.Read(request[:]); count != 0 || !isNetworkTimeout(err) {
		t.Fatalf("connect-only probe sent application data: read=%d err=%v", count, err)
	}
}

func TestConnectFailureStatusUsesOnlyExplicitProxyOutcomes(t *testing.T) {
	if got := connectFailureStatus(context.Background(), &sandboxConnectError{}); got != "unknown" {
		t.Fatalf("proxy rejection without a classified outcome=%q want unknown", got)
	}
	for _, outcome := range []string{"closed", "filtered", "timeout"} {
		if got := connectFailureStatus(context.Background(), &sandboxConnectError{connectStatus: outcome}); got != outcome {
			t.Fatalf("proxy outcome=%q classified as %q", outcome, got)
		}
	}
	timedOut, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if got := connectFailureStatus(timedOut, errors.New("connection failed")); got != "timeout" {
		t.Fatalf("deadline status=%q want timeout", got)
	}
}

func TestApplicationProbeRequestsHaveValidFraming(t *testing.T) {
	for _, protocol := range []string{"redis", "memcached", "postgresql", "kafka", "amqp", "mqtt", "ldap", "mssql", "dns", "mongodb", "rdp", "smb"} {
		request, ok, err := applicationProbeRequest(protocol)
		if err != nil || !ok || len(request) == 0 || len(request) > maxTCPProbeResponseBytes {
			t.Fatalf("protocol %q has no bounded probe request", protocol)
		}
		if bytes.Contains(bytes.ToLower(request), []byte("artex")) {
			t.Fatalf("protocol %q probe request exposes product identity: %x", protocol, request)
		}
		switch protocol {
		case "mssql":
			if int(binary.BigEndian.Uint16(request[2:4])) != len(request) {
				t.Fatalf("MSSQL prelogin length=%d request=%d", binary.BigEndian.Uint16(request[2:4]), len(request))
			}
		case "dns":
			if int(binary.BigEndian.Uint16(request[:2])) != len(request)-2 {
				t.Fatalf("DNS TCP frame length=%d request=%d", binary.BigEndian.Uint16(request[:2]), len(request)-2)
			}
		case "mongodb":
			if int(binary.LittleEndian.Uint32(request[:4])) != len(request) || binary.LittleEndian.Uint32(request[12:16]) != 2013 {
				t.Fatalf("MongoDB OP_MSG frame is invalid: length=%d opcode=%d", binary.LittleEndian.Uint32(request[:4]), binary.LittleEndian.Uint32(request[12:16]))
			}
			bson := request[21:]
			if int(binary.LittleEndian.Uint32(bson[:4])) != len(bson) {
				t.Fatalf("MongoDB BSON length=%d document=%d", binary.LittleEndian.Uint32(bson[:4]), len(bson))
			}
		case "mqtt":
			if request[0] != 0x10 || int(request[1]) != len(request)-2 {
				t.Fatalf("MQTT CONNECT frame is invalid: %x", request)
			}
			body := request[2:]
			if !bytes.Equal(body[:10], []byte{0x00, 0x04, 'M', 'Q', 'T', 'T', 0x04, 0x02, 0x00, 0x01}) {
				t.Fatalf("MQTT CONNECT header is invalid: %x", request)
			}
			clientIDLen := int(binary.BigEndian.Uint16(body[10:12]))
			if clientIDLen == 0 || clientIDLen != len(body)-12 {
				t.Fatalf("MQTT client id length=%d body=%d", clientIDLen, len(body))
			}
			clientID := bytes.ToLower(body[12:])
			if !bytes.HasPrefix(clientID, []byte("probe-")) || bytes.Contains(clientID, []byte("artex")) {
				t.Fatalf("MQTT client id exposes product identity: %q", clientID)
			}
		case "rdp":
			want := []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00,
				0x01, 0x00, 0x08, 0x00, 0x0b, 0x00, 0x00, 0x00}
			if !bytes.Equal(request, want) {
				t.Fatalf("RDP probe is not an X.224 pre-auth negotiation request: %x", request)
			}
		case "smb":
			message := request[4:]
			negotiate := message[64:]
			netBIOSLength := uint32(request[1])<<16 | uint32(request[2])<<8 | uint32(request[3])
			if len(request) != 108 || request[0] != 0 || netBIOSLength != 104 ||
				!bytes.Equal(message[:4], []byte{0xfe, 'S', 'M', 'B'}) ||
				binary.LittleEndian.Uint16(message[12:14]) != 0 ||
				binary.LittleEndian.Uint16(negotiate[0:2]) != 36 ||
				binary.LittleEndian.Uint16(negotiate[2:4]) != 2 ||
				binary.LittleEndian.Uint16(negotiate[36:38]) != 0x0202 ||
				binary.LittleEndian.Uint16(negotiate[38:40]) != 0x0210 ||
				bytes.Equal(negotiate[12:28], make([]byte, 16)) {
				t.Fatalf("SMB2 probe is not a bounded pre-auth NEGOTIATE request: %x", request)
			}
		}
	}
}

func TestProbeApplicationProtocolSendsRedisPingAndCapturesReply(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	want := []byte("*1\r\n$4\r\nPING\r\n")
	serverDone := make(chan error, 1)
	go func() {
		defer server.Close()
		request := make([]byte, len(want))
		if _, err := io.ReadFull(server, request); err != nil {
			serverDone <- err
			return
		}
		if !bytes.Equal(request, want) {
			serverDone <- io.ErrUnexpectedEOF
			return
		}
		if _, err := server.Write([]byte("+PONG\r\n")); err != nil {
			serverDone <- err
			return
		}
		serverDone <- nil
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	response := probeApplicationProtocol(ctx, client, "fixture.invalid", "redis", time.Second)
	if response.IsError || string(response.Data) != "+PONG\r\n" || response.ApplicationRequestSent == nil || !*response.ApplicationRequestSent {
		t.Fatalf("Redis probe response=%+v", response)
	}
	if response.ResponsePhase != "application_protocol" {
		t.Fatalf("Redis response phase=%q", response.ResponsePhase)
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("Redis fixture failed: %v", err)
	}
}

func TestRunTCPProbeMarksUnsolicitedBannerAsBeforeApplicationRequest(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	serverDone := make(chan error, 1)
	go func() {
		defer server.Close()
		_, err := server.Write([]byte("+PONG\r\n"))
		serverDone <- err
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	response := runTCPProbeConnection(ctx, client, ProbeRequest{
		Host: "fixture.invalid", Port: 6379, ApplicationProtocol: "redis", Kind: "auto", TimeoutMS: 3000,
	})
	if response.IsError || string(response.Data) != "+PONG\r\n" || response.ApplicationRequestSent == nil || *response.ApplicationRequestSent {
		t.Fatalf("unsolicited Redis-like response=%+v", response)
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("server banner write failed: %v", err)
	}
}

func TestRunTCPProbeWithConnectionRecordsTimingOnlyWhenObserved(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	serverDone := make(chan error, 1)
	go func() {
		defer server.Close()
		request, ok, err := applicationProbeRequest("redis")
		if err != nil || !ok {
			serverDone <- io.ErrUnexpectedEOF
			return
		}
		got := make([]byte, len(request))
		if _, err := io.ReadFull(server, got); err != nil {
			serverDone <- err
			return
		}
		_, err = server.Write([]byte("+PONG\r\n"))
		serverDone <- err
	}()
	startedAt := time.Now().Add(-time.Millisecond)
	tunnelEstablishedAt := time.Now()
	response := runTCPProbeWithConnection(context.Background(), client, ProbeRequest{
		Kind: "application", ApplicationProtocol: "redis", TimeoutMS: 1000,
	}, startedAt, tunnelEstablishedAt)
	if response.IsError || string(response.Data) != "+PONG\r\n" || response.Timing == nil {
		t.Fatalf("response=%+v", response)
	}
	if response.Timing.EgressTunnelMS < 0 || response.Timing.ProbeTotalMS < response.Timing.EgressTunnelMS ||
		response.Timing.FirstDataReadAfterTunnelMS == nil || *response.Timing.FirstDataReadAfterTunnelMS < 0 ||
		response.Timing.FirstDataReadAfterFirstWriteMS == nil || *response.Timing.FirstDataReadAfterFirstWriteMS < 0 {
		t.Fatalf("invalid observed timing: %+v", response.Timing)
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("Redis fixture failed: %v", err)
	}

	client, server = net.Pipe()
	defer client.Close()
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	startedAt = time.Now()
	tunnelEstablishedAt = startedAt
	response = runTCPProbeWithConnection(ctx, client, ProbeRequest{Kind: "banner", TimeoutMS: 100}, startedAt, tunnelEstablishedAt)
	if response.Timing == nil || response.Timing.FirstDataReadAfterTunnelMS != nil ||
		response.Timing.FirstDataReadAfterFirstWriteMS != nil {
		t.Fatalf("missing response was reported as timed: %+v", response.Timing)
	}
}

func TestRunTCPProbeCapturesResponseTermination(t *testing.T) {
	t.Run("peer closed after response", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		serverDone := make(chan error, 1)
		go func() {
			_, err := server.Write([]byte("banner"))
			closeErr := server.Close()
			if err != nil {
				serverDone <- err
				return
			}
			serverDone <- closeErr
		}()
		response := runTCPProbeConnection(context.Background(), client, ProbeRequest{Kind: "banner", TimeoutMS: 1000})
		if response.ResponsePhase != "banner" || response.ResponseTermination != "peer_closed" || string(response.Data) != "banner" {
			t.Fatalf("probe response=%+v", response)
		}
		if err := <-serverDone; err != nil {
			t.Fatalf("server write failed: %v", err)
		}
	})

	t.Run("read timed out with no bytes", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		response := runTCPProbeConnection(context.Background(), client, ProbeRequest{Kind: "banner", TimeoutMS: 1000})
		if response.ResponsePhase != "banner" || response.ResponseTermination != "timeout" || len(response.Data) != 0 {
			t.Fatalf("probe response=%+v", response)
		}
	})

	t.Run("application protocol without request template keeps banner phase attribution", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		response := runTCPProbeConnection(ctx, client, ProbeRequest{
			Host: "fixture.invalid", Port: 3306, ApplicationProtocol: "mysql", Kind: "auto", TimeoutMS: 600,
		})
		if response.ResponsePhase != "banner" || response.ResponseTermination != "timeout" ||
			response.ApplicationRequestSent == nil || *response.ApplicationRequestSent {
			t.Fatalf("protocol without request template lost banner attribution: %+v", response)
		}
	})

	t.Run("application protocol timeout stays attributed after TLS fallback", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		serverDone := make(chan error, 1)
		go func() {
			defer server.Close()
			request, ok, err := applicationProbeRequest("redis")
			if err != nil || !ok {
				serverDone <- io.ErrUnexpectedEOF
				return
			}
			got := make([]byte, len(request))
			if _, err := io.ReadFull(server, got); err != nil {
				serverDone <- err
				return
			}
			if !bytes.Equal(got, request) {
				serverDone <- io.ErrUnexpectedEOF
				return
			}
			_, err = io.Copy(io.Discard, server)
			serverDone <- err
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		response := runTCPProbeConnection(ctx, client, ProbeRequest{
			Host: "fixture.invalid", Port: 6379, ApplicationProtocol: "redis", Kind: "auto", TimeoutMS: 600,
		})
		if response.Kind != "tls" || response.ResponsePhase != "application_protocol" ||
			response.ResponseTermination != "timeout" || response.ApplicationRequestSent == nil || !*response.ApplicationRequestSent {
			t.Fatalf("TLS fallback lost application-protocol read context: %+v", response)
		}
		if err := client.Close(); err != nil {
			t.Fatalf("close client fixture: %v", err)
		}
		if err := <-serverDone; err != nil {
			t.Fatalf("server fixture failed: %v", err)
		}
	})
}

func TestRunTCPProbeSendsSelectedApplicationTemplateDirectly(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	serverDone := make(chan error, 1)
	go func() {
		defer server.Close()
		request, ok, err := applicationProbeRequest("redis")
		if err != nil || !ok {
			serverDone <- io.ErrUnexpectedEOF
			return
		}
		got := make([]byte, len(request))
		if _, err := io.ReadFull(server, got); err != nil {
			serverDone <- err
			return
		}
		if !bytes.Equal(got, request) {
			serverDone <- io.ErrUnexpectedEOF
			return
		}
		if _, err := server.Write([]byte("+PONG\r\n")); err != nil {
			serverDone <- err
			return
		}
		serverDone <- nil
	}()

	response := runTCPProbeConnection(context.Background(), client, ProbeRequest{
		Host: "fixture.invalid", Port: 6379, ApplicationProtocol: "redis", Kind: "application", TimeoutMS: 1000,
	})
	if response.Kind != "application" || response.ResponsePhase != "application_protocol" ||
		response.ApplicationRequestSent == nil || !*response.ApplicationRequestSent || string(response.Data) != "+PONG\r\n" {
		t.Fatalf("selected application probe response=%+v", response)
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("application probe fixture failed: %v", err)
	}
}

func TestSupportedApplicationProbeProtocolsHaveTemplates(t *testing.T) {
	for _, protocol := range SupportedApplicationProbeProtocols() {
		if request, ok, err := applicationProbeRequest(protocol); err != nil || !ok || len(request) == 0 {
			t.Errorf("supported protocol %q has no probe template", protocol)
		}
	}
	if _, ok, err := applicationProbeRequest("not-a-protocol"); err != nil || ok {
		t.Fatal("unsupported application protocol unexpectedly has a probe template")
	}
	if _, err := normalizeProbeRequest(ProbeRequest{
		Host: "fixture.invalid", Port: 22, Kind: "application", ApplicationProtocol: "ssh", TimeoutMS: 1000,
	}); err == nil {
		t.Fatal("application probe accepted a protocol without a Runner template")
	}
}

func TestProtocolHandshakeProbesSendOnlyPreAuthenticationNegotiation(t *testing.T) {
	for _, protocol := range []string{"rdp", "smb"} {
		t.Run(protocol, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			serverDone := make(chan error, 1)
			go func() {
				defer server.Close()
				requestLength := 19
				if protocol == "smb" {
					requestLength = 108
				}
				request := make([]byte, requestLength)
				if _, err := io.ReadFull(server, request); err != nil {
					serverDone <- err
					return
				}
				if protocol == "rdp" {
					want := []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00,
						0x01, 0x00, 0x08, 0x00, 0x0b, 0x00, 0x00, 0x00}
					if !bytes.Equal(request, want) {
						serverDone <- io.ErrUnexpectedEOF
						return
					}
				} else if !bytes.Equal(request[4:8], []byte{0xfe, 'S', 'M', 'B'}) ||
					binary.LittleEndian.Uint16(request[16:18]) != 0 ||
					binary.LittleEndian.Uint16(request[68:70]) != 36 {
					serverDone <- io.ErrUnexpectedEOF
					return
				}
				if _, err := server.Write([]byte("negotiation-response")); err != nil {
					serverDone <- err
					return
				}
				serverDone <- nil
			}()

			response := probeApplicationProtocol(context.Background(), client, "fixture.invalid", protocol, time.Second)
			if response.IsError || response.ResponsePhase != "application_protocol" ||
				response.ApplicationRequestSent == nil || !*response.ApplicationRequestSent ||
				string(response.Data) != "negotiation-response" {
				t.Fatalf("%s pre-auth negotiation response=%+v", protocol, response)
			}
			if err := <-serverDone; err != nil {
				t.Fatalf("%s pre-auth negotiation fixture failed: %v", protocol, err)
			}
		})
	}
}

func readMQTTConnectRequest(reader io.Reader) ([]byte, error) {
	header := make([]byte, 2)
	if _, err := io.ReadFull(reader, header); err != nil {
		return nil, err
	}
	if header[0] != 0x10 || header[1] > 127 {
		return nil, fmt.Errorf("unexpected MQTT CONNECT header %x", header)
	}
	body := make([]byte, int(header[1]))
	if _, err := io.ReadFull(reader, body); err != nil {
		return nil, err
	}
	return append(header, body...), nil
}

func TestProbeApplicationProtocolDisconnectsMQTTCleanSession(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	serverDone := make(chan error, 1)
	go func() {
		defer server.Close()
		request, err := readMQTTConnectRequest(server)
		if err != nil {
			serverDone <- err
			return
		}
		if request[9] != 0x02 {
			serverDone <- fmt.Errorf("MQTT connect flags=%#x, want clean session", request[9])
			return
		}
		if bytes.Contains(bytes.ToLower(request), []byte("artex")) {
			serverDone <- fmt.Errorf("MQTT probe exposes product identity: %x", request)
			return
		}
		if _, err := server.Write([]byte{0x20, 0x02, 0x00, 0x00}); err != nil {
			serverDone <- err
			return
		}
		disconnect := make([]byte, 2)
		if _, err := io.ReadFull(server, disconnect); err != nil {
			serverDone <- err
			return
		}
		if !bytes.Equal(disconnect, []byte{0xe0, 0x00}) {
			serverDone <- io.ErrUnexpectedEOF
			return
		}
		serverDone <- nil
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	response := probeApplicationProtocol(ctx, client, "fixture.invalid", "mqtt", time.Second)
	if response.IsError || !bytes.Equal(response.Data, []byte{0x20, 0x02, 0x00, 0x00}) {
		t.Fatalf("MQTT probe response=%+v", response)
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("MQTT fixture failed: %v", err)
	}
}

func TestMQTTProbeClientIDIsRandomAndNeutral(t *testing.T) {
	first, ok, err := applicationProbeRequest("mqtt")
	if err != nil || !ok {
		t.Fatalf("first MQTT probe request: ok=%v err=%v", ok, err)
	}
	second, ok, err := applicationProbeRequest("mqtt")
	if err != nil || !ok {
		t.Fatalf("second MQTT probe request: ok=%v err=%v", ok, err)
	}
	if bytes.Equal(first, second) {
		t.Fatalf("MQTT probe reuses a stable client id: %x", first)
	}
	for _, request := range [][]byte{first, second} {
		if bytes.Contains(bytes.ToLower(request), []byte("artex")) {
			t.Fatalf("MQTT probe exposes product identity: %x", request)
		}
		if !bytes.Contains(bytes.ToLower(request), []byte("probe-")) {
			t.Fatalf("MQTT probe lacks a neutral client id: %x", request)
		}
	}
}

func TestProbeApplicationProtocolRetainsPartialMQTTFrame(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	serverDone := make(chan error, 1)
	go func() {
		defer server.Close()
		if _, err := readMQTTConnectRequest(server); err != nil {
			serverDone <- err
			return
		}
		_, err := server.Write([]byte{0x20, 0x02})
		serverDone <- err
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	response := probeApplicationProtocol(ctx, client, "fixture.invalid", "mqtt", time.Second)
	if response.IsError || response.ResponseTermination != "peer_closed" || !bytes.Equal(response.Data, []byte{0x20, 0x02}) {
		t.Fatalf("partial MQTT response=%+v", response)
	}
	if response.ApplicationRequestSent == nil || !*response.ApplicationRequestSent {
		t.Fatalf("application request status=%v", response.ApplicationRequestSent)
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("server fixture failed: %v", err)
	}
}
