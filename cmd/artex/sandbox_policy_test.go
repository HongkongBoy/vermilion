package main

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSandboxEgressPolicyHandlerExposesOnlyPolicyRoutes(t *testing.T) {
	handler := sandboxEgressPolicyHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, tc := range []struct {
		name   string
		method string
		path   string
		want   int
	}{
		{name: "health", method: http.MethodGet, path: "/api/internal/sandbox-egress/health", want: http.StatusNoContent},
		{name: "authorize", method: http.MethodPost, path: "/api/internal/sandbox-egress/authorize", want: http.StatusNoContent},
		{name: "network pool", method: http.MethodPost, path: "/api/internal/sandbox-egress/network-pool", want: http.StatusNoContent},
		{name: "deny", method: http.MethodPost, path: "/api/internal/sandbox-egress/denied", want: http.StatusNoContent},
		{name: "wrong method", method: http.MethodGet, path: "/api/internal/sandbox-egress/authorize", want: http.StatusNotFound},
		{name: "unrelated route", method: http.MethodGet, path: "/api/tasks", want: http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(tc.method, tc.path, nil)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != tc.want {
				t.Fatalf("status=%d, want %d", response.Code, tc.want)
			}
		})
	}
}

func TestSandboxEgressPolicyServerRequiresMutualTLS(t *testing.T) {
	handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	if _, _, err := newSandboxEgressPolicyServer("127.0.0.1:0", handler, nil); err == nil {
		t.Fatal("policy listener accepted missing TLS configuration")
	}
	if _, _, err := newSandboxEgressPolicyServer("127.0.0.1:0", handler, &tls.Config{ClientCAs: x509.NewCertPool()}); err == nil {
		t.Fatal("policy listener accepted TLS without required client certificates")
	}
}
