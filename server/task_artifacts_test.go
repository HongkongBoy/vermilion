package server

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDownloadTaskArtifactUsesTaskWorkspaceAndStreamsFile(t *testing.T) {
	dataDir := t.TempDir()
	task := &Task{ID: "12"}
	manager := &Manager{dir: dataDir, tasks: map[string]*Task{"12": task}}
	server := &Server{m: manager}
	artifactDir := filepath.Join(taskWorkspaceDir(dataDir, task.ID, task.WorkspaceKey), "artifacts")
	if err := os.MkdirAll(artifactDir, 0o700); err != nil {
		t.Fatal(err)
	}
	want := []byte{0, 0xff, 'z'}
	if err := os.WriteFile(filepath.Join(artifactDir, "evidence.img"), want, 0o600); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("GET", "/api/tasks/12/artifacts/evidence.img", nil)
	request.SetPathValue("id", "12")
	request.SetPathValue("name", "evidence.img")
	response := httptest.NewRecorder()
	server.downloadTaskArtifact(response, request)
	if response.Code != 200 {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if response.Body.String() != string(want) {
		t.Fatalf("download bytes=%v, want %v", response.Body.Bytes(), want)
	}
	if got := response.Header().Get("Content-Disposition"); got == "" {
		t.Fatal("missing attachment disposition")
	}
}

func TestValidTaskArtifactNameRejectsTraversalAndControls(t *testing.T) {
	for _, name := range []string{"", ".", "..", "../secret", "a/b", "bad\nname", strings.Repeat("a", 121)} {
		if validTaskArtifactName(name) {
			t.Errorf("accepted unsafe artifact name %q", name)
		}
	}
	for _, name := range []string{"backup.zip", "db-1.snapshot", "Evidence_01.bin"} {
		if !validTaskArtifactName(name) {
			t.Errorf("rejected safe artifact name %q", name)
		}
	}
}

func TestCleanupIncompleteTaskArtifactsOnlyRemovesOwnedPartialFiles(t *testing.T) {
	taskDir := t.TempDir()
	artifactDir := filepath.Join(taskDir, "artifacts")
	if err := os.MkdirAll(artifactDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, contents := range map[string]string{
		".artex-artifact-crash.partial": "partial",
		"report.bin":                    "complete",
	} {
		if err := os.WriteFile(filepath.Join(artifactDir, name), []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := cleanupIncompleteTaskArtifacts(taskDir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(artifactDir, ".artex-artifact-crash.partial")); !os.IsNotExist(err) {
		t.Fatalf("partial artifact still exists: %v", err)
	}
	if _, err := os.Stat(filepath.Join(artifactDir, "report.bin")); err != nil {
		t.Fatalf("complete artifact was removed: %v", err)
	}
}
