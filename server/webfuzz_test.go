package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWebFuzzLoopbackURL(t *testing.T) {
	for _, raw := range []string{"http://127.0.0.1:17999", "http://localhost:17999", "http://[::1]:17999"} {
		if !webfuzzLoopbackURL(raw) {
			t.Errorf("loopback URL rejected: %s", raw)
		}
	}
	for _, raw := range []string{"http://example.com:17999", "https://10.0.0.5:17999", "127.0.0.1:17999", "ftp://127.0.0.1:17999"} {
		if webfuzzLoopbackURL(raw) {
			t.Errorf("non-loopback URL accepted: %s", raw)
		}
	}
}

func TestWebFuzzRuntimeConfigFromFiles(t *testing.T) {
	t.Setenv(webfuzzURLEnv, "")
	t.Setenv(webfuzzTokenEnv, "")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "url.txt"), []byte("http://127.0.0.1:17999/"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "token.txt"), []byte("token-from-file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "replayd.exe"), []byte("placeholder"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := webfuzzRuntimeConfigFrom(dir)
	if cfg.URL != "http://127.0.0.1:17999" || cfg.Token != "token-from-file" || !cfg.Installed || !cfg.Configured {
		t.Fatalf("unexpected runtime config: %+v", cfg)
	}
}

func fakeReplaydHealthServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/health" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer test-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","version":"2.4.1-sentinel","commit":"sentinel-2.4.1","listen":"127.0.0.1:17999","authRequired":true,"flowCount":3,"proxy":{"running":true,"listen":"127.0.0.1:17998","caReady":true}}`))
	}))
}

func TestProbeReplayd(t *testing.T) {
	srv := fakeReplaydHealthServer(t)
	defer srv.Close()
	health, err := probeReplayd(context.Background(), srv.URL, "test-token")
	if err != nil {
		t.Fatal(err)
	}
	if health.Status != "ok" || health.Version != "2.4.1-sentinel" || !health.Proxy.Running || health.FlowCount != 3 {
		t.Fatalf("unexpected health: %+v", health)
	}
	if _, err := probeReplayd(context.Background(), srv.URL, "wrong-token"); err == nil {
		t.Fatal("wrong token accepted")
	}
}

func TestWebFuzzStatusAndOpen(t *testing.T) {
	srv := fakeReplaydHealthServer(t)
	defer srv.Close()
	t.Setenv(webfuzzURLEnv, srv.URL)
	t.Setenv(webfuzzTokenEnv, "test-token")
	t.Setenv(webfuzzDirEnv, t.TempDir())
	s := &Server{}

	rec := httptest.NewRecorder()
	s.webfuzzStatus(rec, httptest.NewRequest(http.MethodGet, "/api/webfuzz/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["running"] != true || body["version"] != "2.4.1-sentinel" {
		t.Fatalf("status body=%+v", body)
	}
	if strings.Contains(rec.Body.String(), "test-token") {
		t.Fatal("webfuzz status leaked the replayd token")
	}
	proxy, _ := body["proxy"].(map[string]any)
	if proxy["running"] != true || proxy["listen"] != "127.0.0.1:17998" {
		t.Fatalf("proxy status=%+v", body["proxy"])
	}

	openRec := httptest.NewRecorder()
	s.webfuzzOpen(openRec, httptest.NewRequest(http.MethodGet, "/api/webfuzz/open", nil))
	if openRec.Code != http.StatusFound {
		t.Fatalf("open HTTP %d: %s", openRec.Code, openRec.Body.String())
	}
	location, err := url.Parse(openRec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if location.Scheme != "http" || location.Host != strings.TrimPrefix(srv.URL, "http://") || location.Query().Get("token") != "test-token" {
		t.Fatalf("unexpected redirect: %s", location.String())
	}
	if openRec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("open cache-control=%q", openRec.Header().Get("Cache-Control"))
	}
}
