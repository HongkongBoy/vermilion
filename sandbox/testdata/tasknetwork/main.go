// 仅供 TestTaskNetworkRealDockerIsolation 在无 Python 的临时容器内使用。
package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	switch {
	case len(os.Args) == 2 && os.Args[1] == "serve":
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
		defer stop()
		server := &http.Server{
			Addr:              ":8000",
			ReadHeaderTimeout: 2 * time.Second,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodHead || r.RequestURI != "/" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				fmt.Println("HEAD /")
				w.WriteHeader(http.StatusOK)
			}),
		}
		go func() {
			select {
			case <-ctx.Done():
			case <-time.After(120 * time.Second):
			}
			if err := server.Close(); err != nil {
				fmt.Fprintln(os.Stderr, "测试服务未正常关闭")
			}
		}()
		if err := server.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
			os.Exit(1)
		}
	case len(os.Args) == 3 && os.Args[1] == "head":
		os.Exit(checkService(os.Args[2]))
	default:
		os.Exit(2)
	}
}

func checkService(address string) int {
	ip, err := netip.ParseAddr(address)
	if err != nil || !ip.Is4() || !ip.IsPrivate() {
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, "http://"+ip.String()+":8000/", nil)
	if err != nil {
		return 2
	}
	// 只检查测试分配的地址。代理、跳转、服务故障都不能作为网络隔离的证据。
	dialer := &net.Dialer{Timeout: time.Second}
	transport := &http.Transport{
		DialContext:           dialer.DialContext,
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: time.Second,
	}
	res, err := transport.RoundTrip(req)
	if err != nil {
		if unreachable(err) {
			return 23
		}
		return 24
	}
	if err := res.Body.Close(); err != nil || res.StatusCode != http.StatusOK {
		return 24
	}
	return 0
}

func unreachable(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "dial" &&
		(op.Timeout() || errors.Is(op, syscall.ENETUNREACH) || errors.Is(op, syscall.EHOSTUNREACH))
}
