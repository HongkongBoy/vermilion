package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

// newSandboxEgressPolicyServer exposes only the egress policy contract on its
// own mTLS listener. This keeps an internal client CA from changing browser
// authentication on the operator-facing control-plane listener.
func newSandboxEgressPolicyServer(addr string, next http.Handler, tlsConfig *tls.Config) (*http.Server, net.Listener, error) {
	if strings.TrimSpace(addr) == "" {
		return nil, nil, fmt.Errorf("sandbox egress policy listen address is required")
	}
	if next == nil {
		return nil, nil, fmt.Errorf("sandbox egress policy handler is required")
	}
	if tlsConfig == nil || tlsConfig.ClientAuth != tls.RequireAndVerifyClientCert || tlsConfig.ClientCAs == nil {
		return nil, nil, fmt.Errorf("sandbox egress policy listener requires mTLS")
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	server := &http.Server{
		Addr:              addr,
		Handler:           sandboxEgressPolicyHandler(next),
		ReadHeaderTimeout: 10 * time.Second,
	}
	return server, tls.NewListener(listener, tlsConfig), nil
}

func sandboxEgressPolicyHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		allowed := (r.Method == http.MethodGet && r.URL.Path == "/api/internal/sandbox-egress/health") ||
			(r.Method == http.MethodPost && (r.URL.Path == "/api/internal/sandbox-egress/authorize" || r.URL.Path == "/api/internal/sandbox-egress/denied" || r.URL.Path == "/api/internal/sandbox-egress/network-pool" || r.URL.Path == "/api/internal/sandbox-egress/honeypot"))
		if !allowed {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}
