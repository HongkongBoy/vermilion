package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSecurityPluginSpecs(t *testing.T) {
	specs := securityPluginSpecs()
	if len(specs) != 2 {
		t.Fatalf("specs=%d, want 2", len(specs))
	}
	seenPorts := map[int]bool{}
	seenMCP := map[string]bool{}
	for _, spec := range specs {
		if spec.HostPort <= 0 || seenPorts[spec.HostPort] {
			t.Errorf("invalid/duplicate host port for %s: %d", spec.ID, spec.HostPort)
		}
		seenPorts[spec.HostPort] = true
		if spec.MCPName == "" || seenMCP[spec.MCPName] {
			t.Errorf("invalid/duplicate MCP name for %s: %q", spec.ID, spec.MCPName)
		}
		seenMCP[spec.MCPName] = true
		if len(spec.AgentKeys) != 1 || spec.AgentKeys[0] != "worker" {
			t.Errorf("%s default agent visibility=%v, want worker only", spec.ID, spec.AgentKeys)
		}
		if spec.Memory == "" || spec.CPUs == "" || spec.PidsLimit <= 0 {
			t.Errorf("%s missing resource limits: memory=%q cpus=%q pids=%d", spec.ID, spec.Memory, spec.CPUs, spec.PidsLimit)
		}
		if spec.MCPPath != "/mcp" || spec.HealthPath != "/healthz" {
			t.Errorf("%s endpoints mcp=%q health=%q", spec.ID, spec.MCPPath, spec.HealthPath)
		}
		if len(spec.Artifacts) == 0 {
			t.Errorf("%s has no cached upstream artifact", spec.ID)
		}
		for _, artifact := range spec.Artifacts {
			if artifact.FileName == "" || len(artifact.URLs) == 0 || len(artifact.SHA256) != 64 || artifact.Size <= 0 {
				t.Errorf("%s incomplete artifact spec: %+v", spec.ID, artifact)
			}
		}
		if spec.BuildArgs["BASE_IMAGE"] == "" {
			t.Errorf("%s missing BASE_IMAGE build arg", spec.ID)
		}
	}
}

func TestSecurityPluginBuildContextsExist(t *testing.T) {
	t.Setenv(securityPluginsDirEnv, filepath.Join("..", "security-plugins"))
	for _, spec := range securityPluginSpecs() {
		if !securityPluginBuildReady(spec) {
			t.Errorf("%s build context is not ready", spec.ID)
		}
	}
}

func TestSecurityPluginsListWithoutDB(t *testing.T) {
	t.Setenv(securityPluginsDirEnv, filepath.Join("..", "security-plugins"))
	s := &Server{}
	rec := httptest.NewRecorder()
	s.securityPluginsList(rec, httptest.NewRequest(http.MethodGet, "/api/security-plugins", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		DockerAvailable bool                   `json:"docker_available"`
		Items           []securityPluginStatus `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Items) != 2 {
		t.Fatalf("items=%d, want 2: %s", len(body.Items), rec.Body.String())
	}
	for _, item := range body.Items {
		if item.ID == "" || item.Name == "" || item.HostPort <= 0 {
			t.Errorf("incomplete item: %+v", item)
		}
	}
	if body.DockerAvailable {
		// The test host has Docker; the spec images may or may not exist, but
		// status must never panic or return malformed rows.
		for _, item := range body.Items {
			if item.Installed && item.Image == "" {
				t.Errorf("installed item without image: %+v", item)
			}
		}
	}
}

func TestSecurityPluginActionBusyAndUnknown(t *testing.T) {
	securityPluginJobs.mu.Lock()
	oldJobs := securityPluginJobs.jobs
	securityPluginJobs.jobs = map[string]*securityPluginJob{
		"java-chains": {State: "installing", Message: "test busy"},
	}
	securityPluginJobs.mu.Unlock()
	t.Cleanup(func() {
		securityPluginJobs.mu.Lock()
		securityPluginJobs.jobs = oldJobs
		securityPluginJobs.mu.Unlock()
	})

	req := httptest.NewRequest(http.MethodPost, "/api/security-plugins/java-chains/install", nil)
	req.SetPathValue("id", "java-chains")
	rec := httptest.NewRecorder()
	(&Server{}).securityPluginAction("install")(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("busy install HTTP %d: %s", rec.Code, rec.Body.String())
	}

	unknown := httptest.NewRequest(http.MethodPost, "/api/security-plugins/not-a-plugin/install", nil)
	unknown.SetPathValue("id", "not-a-plugin")
	rec = httptest.NewRecorder()
	(&Server{}).securityPluginAction("install")(rec, unknown)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown plugin HTTP %d: %s", rec.Code, rec.Body.String())
	}
}

func TestSecurityPluginArtifactCacheDownloadAndVerify(t *testing.T) {
	payload := []byte("verified-plugin-artifact")
	sum := sha256.Sum256(payload)
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "temporary failure", http.StatusBadGateway)
	}))
	defer bad.Close()
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer good.Close()

	spec := securityPluginSpec{
		ID: "test-cache-download",
		Artifacts: []securityPluginArtifact{{
			FileName: "demo.jar",
			URLs:     []string{bad.URL + "/demo.jar", good.URL + "/demo.jar"},
			SHA256:   fmt.Sprintf("%x", sum),
			Size:     int64(len(payload)),
		}},
	}
	s := &Server{dataDir: t.TempDir()}
	logBuf := &dockerTailBuffer{limit: 4096}
	if err := s.ensureSecurityPluginArtifacts(context.Background(), spec, logBuf); err != nil {
		t.Fatalf("download failed: %v\n%s", err, logBuf.String())
	}
	cachePath := filepath.Join(securityPluginArtifactCacheDir(s, spec), "demo.jar")
	got, err := os.ReadFile(cachePath)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("cached content mismatch: err=%v got=%q", err, got)
	}
	if !securityPluginArtifactValid(cachePath, spec.Artifacts[0]) {
		t.Fatal("downloaded artifact failed validation")
	}

	// Corrupt cache must be replaced by a fresh download, not reused.
	if err := os.WriteFile(cachePath, []byte("corrupted"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.ensureSecurityPluginArtifacts(context.Background(), spec, logBuf); err != nil {
		t.Fatalf("re-download failed: %v", err)
	}
	if got, _ := os.ReadFile(cachePath); !bytes.Equal(got, payload) {
		t.Fatalf("corrupt cache was not replaced: %q", got)
	}
}

func TestStageSecurityPluginArtifacts(t *testing.T) {
	root := t.TempDir()
	t.Setenv(securityPluginsDirEnv, root)
	spec := securityPluginSpec{
		ID:       "test-stage",
		BuildDir: "test-stage",
		Artifacts: []securityPluginArtifact{{
			FileName: "demo.bin",
			URLs:     []string{"https://example.invalid/demo.bin"},
			SHA256:   strings.Repeat("0", 64),
			Size:     4,
		}},
	}
	buildDir := filepath.Join(root, spec.BuildDir)
	if err := os.MkdirAll(buildDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cacheDir := filepath.Join(t.TempDir(), "cache")
	s := &Server{dataDir: cacheDir}
	// s.dataDir is the base; ensure cache path used by the helper exists.
	artifactCache := securityPluginArtifactCacheDir(s, spec)
	if err := os.MkdirAll(artifactCache, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(artifactCache, "demo.bin"), []byte("demo"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Use the real digest so validation/staging succeeds.
	sum := sha256.Sum256([]byte("demo"))
	spec.Artifacts[0].SHA256 = fmt.Sprintf("%x", sum)

	cleanup, err := stageSecurityPluginArtifacts(s, spec)
	if err != nil {
		t.Fatalf("stage failed: %v", err)
	}
	staged := filepath.Join(buildDir, securityPluginCacheDir, "demo.bin")
	if got, err := os.ReadFile(staged); err != nil || string(got) != "demo" {
		t.Fatalf("staged file mismatch: err=%v got=%q", err, got)
	}
	if _, err := os.Stat(filepath.Join(artifactCache, "demo.bin")); err != nil {
		t.Fatalf("cache was removed by staging: %v", err)
	}
	cleanup()
	if _, err := os.Stat(staged); !os.IsNotExist(err) {
		t.Fatalf("staged file remains after cleanup: %v", err)
	}
	if _, err := os.Stat(filepath.Join(artifactCache, "demo.bin")); err != nil {
		t.Fatalf("cache must survive cleanup: %v", err)
	}
}
