package server

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"

	"github.com/google/uuid"
)

func taskWorkspaceRoot(dataDir, workspaceKey string) string {
	if workspaceKey == "" {
		return dataDir
	}
	key, err := uuid.Parse(workspaceKey)
	if err != nil {
		digest := sha256.Sum256([]byte(workspaceKey))
		return filepath.Join(dataDir, "task-workspaces", "invalid-"+hex.EncodeToString(digest[:]))
	}
	return filepath.Join(dataDir, "task-workspaces", key.String())
}

func taskWorkspaceDir(dataDir, taskID, workspaceKey string) string {
	return filepath.Join(taskWorkspaceRoot(dataDir, workspaceKey), "tasks", taskID)
}
