//go:build linux || darwin || freebsd

package server

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestWorkspaceDiskUsageCountsAllocationAcrossWorkspaces(t *testing.T) {
	dataDir := t.TempDir()
	m := &Manager{dir: dataDir}
	workspace := m.workspaceRoot()
	taskFiles := filepath.Join(dataDir, "task-workspaces", "fixture", "tasks", "1")
	legacyTasks := filepath.Join(dataDir, "tasks")
	traffic := filepath.Join(dataDir, "traffic")
	for _, dir := range []string{workspace, taskFiles, legacyTasks, traffic} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	shared := filepath.Join(workspace, "shared.txt")
	legacy := filepath.Join(legacyTasks, "legacy.txt")
	outside := filepath.Join(traffic, "unrelated.txt")
	for _, path := range []string{shared, legacy, outside} {
		if err := os.WriteFile(path, []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(shared, filepath.Join(taskFiles, "hardlink")); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(workspace, "reference")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	sparse := filepath.Join(taskFiles, "sparse")
	file, err := os.Create(sparse)
	if err != nil {
		t.Fatal(err)
	}
	truncateErr := file.Truncate(32 << 20)
	if closeErr := file.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if truncateErr != nil {
		t.Fatal(truncateErr)
	}
	counted := []string{workspace, shared, link, legacyTasks, legacy, filepath.Join(dataDir, "task-workspaces"),
		filepath.Join(dataDir, "task-workspaces", "fixture"), filepath.Dir(taskFiles), taskFiles, sparse}
	var expected uint64
	for _, path := range counted {
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		expected += uint64(info.Sys().(*syscall.Stat_t).Blocks) * 512
	}
	if got, err := m.workspaceDiskUsage(t.Context()); err != nil || got != expected {
		t.Fatalf("workspace allocation = %d, want %d, err = %v", got, expected, err)
	}
}
