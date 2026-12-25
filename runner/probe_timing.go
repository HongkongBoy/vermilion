package runner

import (
	"context"
	"net"
	"sync"
	"time"
)

// ProbeTiming preserves bounded monotonic durations because proxy and network
// overhead can dominate the target service's response time.
type ProbeTiming struct {
	EgressTunnelMS                 int64  `json:"egress_tunnel_ms"`
	FirstDataReadAfterTunnelMS     *int64 `json:"first_data_read_after_tunnel_ms,omitempty"`
	FirstDataReadAfterFirstWriteMS *int64 `json:"first_data_read_after_first_write_ms,omitempty"`
	ProbeTotalMS                   int64  `json:"probe_total_ms"`
}

type probeTimingConn struct {
	net.Conn
	tunnelEstablishedAt       time.Time
	firstWriteAt              time.Time
	firstResponseAt           time.Time
	firstResponseAfterWriteAt time.Time
	mu                        sync.Mutex
}

func runTCPProbeWithConnection(ctx context.Context, conn net.Conn, request ProbeRequest, startedAt, tunnelEstablishedAt time.Time) ProbeResponse {
	timedConn := &probeTimingConn{Conn: conn, tunnelEstablishedAt: tunnelEstablishedAt}
	response := runTCPProbeConnection(ctx, timedConn, request)
	response.Timing = timedConn.snapshot(startedAt)
	return response
}

func (c *probeTimingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		readAt := time.Now()
		c.mu.Lock()
		if c.firstResponseAt.IsZero() {
			c.firstResponseAt = readAt
		}
		if !c.firstWriteAt.IsZero() && c.firstResponseAfterWriteAt.IsZero() {
			c.firstResponseAfterWriteAt = readAt
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *probeTimingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.mu.Lock()
		if c.firstWriteAt.IsZero() {
			c.firstWriteAt = time.Now()
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *probeTimingConn) snapshot(startedAt time.Time) *ProbeTiming {
	completedAt := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()

	timing := &ProbeTiming{
		EgressTunnelMS: c.tunnelEstablishedAt.Sub(startedAt).Milliseconds(),
		ProbeTotalMS:   completedAt.Sub(startedAt).Milliseconds(),
	}
	if !c.firstResponseAt.IsZero() {
		elapsed := c.firstResponseAt.Sub(c.tunnelEstablishedAt).Milliseconds()
		timing.FirstDataReadAfterTunnelMS = &elapsed
	}
	if !c.firstResponseAfterWriteAt.IsZero() {
		elapsed := c.firstResponseAfterWriteAt.Sub(c.firstWriteAt).Milliseconds()
		timing.FirstDataReadAfterFirstWriteMS = &elapsed
	}
	return timing
}
