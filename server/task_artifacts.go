package server

import (
	"errors"
	"log"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/wpsec/ARTEX-local/runner"
)

func (s *Server) downloadTaskArtifact(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.m == nil {
		writeErr(w, http.StatusServiceUnavailable, "任务数据源不可用")
		return
	}
	taskID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "任务 ID 无效")
		return
	}
	key := strconv.FormatInt(taskID, 10)
	task, ok := s.m.Task(key)
	if !ok || task == nil {
		writeErr(w, http.StatusNotFound, "任务不存在")
		return
	}
	if s.engine != nil && s.engine.IsDeleting(key) {
		writeErr(w, http.StatusConflict, "任务正在删除")
		return
	}
	name := r.PathValue("name")
	if !validTaskArtifactName(name) {
		writeErr(w, http.StatusBadRequest, "产物文件名无效")
		return
	}
	artifactDir := filepath.Join(taskWorkspaceDir(s.m.dir, key, task.WorkspaceKey), "artifacts")
	dirInfo, err := os.Lstat(artifactDir)
	if err != nil || !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 {
		writeErr(w, http.StatusNotFound, "任务产物不存在")
		return
	}
	root, err := os.OpenRoot(artifactDir)
	if err != nil {
		writeErr(w, http.StatusNotFound, "任务产物不存在")
		return
	}
	defer func() {
		if err := root.Close(); err != nil {
			log.Printf("[task-artifact] task %s: close artifact root: %v", key, err)
		}
	}()
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 0 || info.Size() > runner.MaxArtifactBytes {
		writeErr(w, http.StatusNotFound, "任务产物不存在")
		return
	}
	file, err := root.Open(name)
	if err != nil {
		writeErr(w, http.StatusNotFound, "任务产物不存在")
		return
	}
	defer func() {
		if err := file.Close(); err != nil {
			log.Printf("[task-artifact] task %s artifact %q: close file: %v", key, name, err)
		}
	}()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || opened.Size() != info.Size() || opened.Size() > runner.MaxArtifactBytes {
		writeErr(w, http.StatusNotFound, "任务产物不存在")
		return
	}
	disposition := mime.FormatMediaType("attachment", map[string]string{"filename": name})
	if disposition == "" {
		writeErr(w, http.StatusBadRequest, "产物文件名无效")
		return
	}
	w.Header().Set("Content-Disposition", disposition)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, no-store")
	http.ServeContent(w, r, name, opened.ModTime(), file)
}

func validTaskArtifactName(name string) bool {
	if name == "" || name == "." || name == ".." || filepath.Base(name) != name || len(name) > 120 {
		return false
	}
	for _, ch := range name {
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || strings.ContainsRune("._-", ch)) {
			return false
		}
	}
	return true
}

func cleanupIncompleteTaskArtifacts(taskDir string) error {
	artifactDir := filepath.Join(taskDir, "artifacts")
	dirInfo, err := os.Lstat(artifactDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 {
		return os.ErrInvalid
	}
	root, err := os.OpenRoot(artifactDir)
	if err != nil {
		return err
	}
	defer func() {
		if err := root.Close(); err != nil {
			log.Printf("[task-artifact] close cleanup root: %v", err)
		}
	}()
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	entries, err := dir.ReadDir(-1)
	closeErr := dir.Close()
	if err != nil || closeErr != nil {
		return errors.Join(err, closeErr)
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, ".artex-artifact-") || !strings.HasSuffix(name, ".partial") {
			continue
		}
		info, err := root.Lstat(name)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return os.ErrInvalid
		}
		if err := root.Remove(name); err != nil {
			return err
		}
	}
	return nil
}
