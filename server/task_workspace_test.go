package server

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestTaskWorkspacePathsAreIsolatedAndLegacyCompatible(t *testing.T) {
	dataDir := t.TempDir()
	keyOne := "6e8f2f27-4c80-4af7-9f12-e915a0c4e31b"
	keyTwo := "85f927d4-4ea3-4de6-9947-2d2074a3ef64"

	if got := taskWorkspaceRoot(dataDir, ""); got != dataDir {
		t.Fatalf("legacy workspace root=%q, want %q", got, dataDir)
	}
	rootOne := taskWorkspaceRoot(dataDir, keyOne)
	rootTwo := taskWorkspaceRoot(dataDir, keyTwo)
	if rootOne == rootTwo || !strings.HasPrefix(rootOne, filepath.Join(dataDir, "task-workspaces")+string(filepath.Separator)) {
		t.Fatalf("task workspaces are not isolated under data root: one=%q two=%q", rootOne, rootTwo)
	}
	if got, want := taskWorkspaceDir(dataDir, "42", keyOne), filepath.Join(rootOne, "tasks", "42"); got != want {
		t.Fatalf("task workspace=%q, want %q", got, want)
	}

	traversal := taskWorkspaceRoot(dataDir, "../../outside")
	if !strings.HasPrefix(traversal, filepath.Join(dataDir, "task-workspaces", "invalid-")) || strings.Contains(traversal, "outside") {
		t.Fatalf("invalid workspace key escaped its root: %q", traversal)
	}
}
