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

	"vermilion/traffic"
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

func TestEnsureRequestHost(t *testing.T) {
	raw := "GET /items HTTP/1.1\nUser-Agent: test\n\n"
	got := ensureRequestHost(raw, "api.example.test:8443")
	if !strings.Contains(got, "GET /items HTTP/1.1\nHost: api.example.test:8443\n") {
		t.Fatalf("host was not inserted after the request line: %q", got)
	}
	unchanged := "GET /items HTTP/1.1\nhost: existing.test\n\n"
	if got := ensureRequestHost(unchanged, "ignored.test"); got != unchanged {
		t.Fatalf("existing Host header was modified: %q", got)
	}
	crlf := "GET / HTTP/1.1\r\nA: B\r\n\r\n"
	if got := ensureRequestHost(crlf, "api.example.test\r\nX-Injected: 1"); strings.Contains(got, "X-Injected") || !strings.Contains(got, "Host: api.example.test\r\n") {
		t.Fatalf("host header was not sanitized/preserved correctly: %q", got)
	}
}

func TestWebFuzzCreateTab(t *testing.T) {
	var got struct {
		Name       string `json:"name"`
		RawRequest string `json:"rawRequest"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/tabs" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer test-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"tab_123","name":"created"}`))
	}))
	defer srv.Close()

	cfg := webfuzzConfig{URL: srv.URL, Token: "test-token", Configured: true}
	raw := "GET /upload HTTP/1.1\r\nHost: api.example.test\r\n\r\n"
	id, err := webfuzzCreateTab(context.Background(), cfg, webfuzzTrafficTabName(raw), raw)
	if err != nil {
		t.Fatal(err)
	}
	if id != "tab_123" || got.Name != "WebFuzz · GET /upload HTTP/1.1" || got.RawRequest != raw {
		t.Fatalf("id=%q request=%+v", id, got)
	}
}

func TestWebFuzzSendTraffic(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
		VALUES('traffic-1',1,'api.example.test','POST','/upload','http://api.example.test/upload',200,'text/plain',4,2,'')`); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body)
		VALUES('traffic-1',?,'HTTP/1.1 200 OK',?,?)`,
		"POST /upload HTTP/1.1\r\nContent-Length: 4", []byte("data"), []byte("ok")); err != nil {
		t.Fatal(err)
	}

	var got struct {
		Name       string `json:"name"`
		RawRequest string `json:"rawRequest"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/health" && r.Method == http.MethodGet:
			if r.Header.Get("Authorization") != "Bearer test-token" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"ok","version":"2.4.1-sentinel","authRequired":true,"proxy":{"running":true,"listen":"127.0.0.1:17998","caReady":true}}`))
		case r.URL.Path == "/api/tabs" && r.Method == http.MethodPost:
			if r.Header.Get("Authorization") != "Bearer test-token" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"tab_456"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	t.Setenv(webfuzzURLEnv, srv.URL)
	t.Setenv(webfuzzTokenEnv, "test-token")
	t.Setenv(webfuzzDirEnv, t.TempDir())

	s := &Server{m: &Manager{traffic: tr}}
	req := httptest.NewRequest(http.MethodPost, "/api/webfuzz/traffic",
		strings.NewReader(`{"id":"traffic-1","host":"api.example.test","scheme":"http","target":"api.example.test:8080"}`))
	rec := httptest.NewRecorder()
	s.webfuzzSendTraffic(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("send traffic HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var out webfuzzTrafficResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.TabID != "tab_456" {
		t.Fatalf("tab id=%q", out.TabID)
	}
	u, err := url.Parse(out.OpenURL)
	if err != nil {
		t.Fatal(err)
	}
	if u.Path != "/api/webfuzz/open" || u.Query().Get("tab") != "tab_456" || u.Query().Get("scheme") != "http" || u.Query().Get("target") != "api.example.test:8080" {
		t.Fatalf("open URL=%q", out.OpenURL)
	}
	if got.Name != "WebFuzz · POST /upload HTTP/1.1" {
		t.Fatalf("tab name=%q", got.Name)
	}
	if !strings.Contains(got.RawRequest, "Host: api.example.test\r\n") || !strings.Contains(got.RawRequest, "Content-Length: 4") {
		t.Fatalf("raw request=%q", got.RawRequest)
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

	openReq := httptest.NewRequest(http.MethodGet, "/api/webfuzz/open", nil)
	openReq.Host = "127.0.0.1:8787"
	openRec := httptest.NewRecorder()
	s.webfuzzOpen(openRec, openReq)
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
	if got := location.Query().Get("return"); got != "http://127.0.0.1:8787/function/webfuzz" {
		t.Fatalf("return URL = %q", got)
	}
	if openRec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("open cache-control=%q", openRec.Header().Get("Cache-Control"))
	}

	tabReq := httptest.NewRequest(http.MethodGet, "/api/webfuzz/open?tab=tab_123&scheme=http&target=127.0.0.1:9999", nil)
	tabReq.Host = "127.0.0.1:8787"
	tabRec := httptest.NewRecorder()
	s.webfuzzOpen(tabRec, tabReq)
	if tabRec.Code != http.StatusFound {
		t.Fatalf("open tab HTTP %d: %s", tabRec.Code, tabRec.Body.String())
	}
	tabLocation, err := url.Parse(tabRec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if tabLocation.Path != "/repeater" || tabLocation.Query().Get("tab") != "tab_123" || tabLocation.Query().Get("token") != "test-token" ||
		tabLocation.Query().Get("scheme") != "http" || tabLocation.Query().Get("target") != "127.0.0.1:9999" {
		t.Fatalf("unexpected tab redirect: %s", tabLocation.String())
	}
}
