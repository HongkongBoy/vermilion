package main

import (
	"context"
	"net"
	"syscall"
	"testing"
)

func TestUnreachableRequiresDialEvidence(t *testing.T) {
	for _, tc := range []struct {
		op   string
		err  error
		want bool
	}{
		{"dial", syscall.ENETUNREACH, true},
		{"dial", syscall.EHOSTUNREACH, true},
		{"dial", context.DeadlineExceeded, true},
		{"dial", syscall.ECONNREFUSED, false},
		{"read", context.DeadlineExceeded, false},
		{"read", syscall.ECONNRESET, false},
		{"write", syscall.EPIPE, false},
	} {
		if got := unreachable(&net.OpError{Op: tc.op, Err: tc.err}); got != tc.want {
			t.Errorf("%s %v: unreachable=%t, want %t", tc.op, tc.err, got, tc.want)
		}
	}
	if unreachable(context.DeadlineExceeded) {
		t.Error("任务整体超时不能证明连接被阻断")
	}
}
