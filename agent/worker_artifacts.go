package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/wpsec/ARTEX-local/runner"
)

const (
	maxTaskArtifactBytes = 2 << 30
	maxTaskArtifactFiles = 256
)

type savedArtifact struct {
	Name   string
	Size   int64
	SHA256 string
}

func taskArtifactsDir(base string, taskID int64) string {
	if strings.TrimSpace(base) == "" || taskID <= 0 {
		return ""
	}
	return filepath.Join(base, "artifacts")
}

func (r *RemoteWorkerCommandRunner) artifactTool(run WorkerCommandRun) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "SaveArtifact",
		Description: "Streams a binary file from isolated Runner scratch into the task's persistent artifacts. Use for backups, archives, and other files that must remain downloadable. The file contents are not returned to the model.",
		Prompt:      "file_path is relative to the current isolated Runner scratch. filename is optional; by default the source basename is preserved. This tool saves the original bytes and returns size, SHA-256, and a download link.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"file_path": map[string]any{"type": "string", "description": "Scratch-relative path of the binary file to preserve."},
				"filename":  map[string]any{"type": "string", "description": "Optional output filename."},
			},
			"required": []any{"file_path"},
		},
		Run: func(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var request struct {
				FilePath string `json:"file_path"`
				Filename string `json:"filename"`
			}
			if err := json.Unmarshal(input, &request); err != nil {
				return actool.Result{}, err
			}
			if strings.TrimSpace(request.FilePath) == "" {
				return actool.Errorf("Error: file_path is required"), nil
			}
			client, _, err := r.clientForRun(run.TaskID)
			if err != nil {
				return actool.Errorf("Error: isolated Runner artifact settings are invalid"), nil
			}
			stream, err := client.OpenArtifact(ctx, run.TaskID, run.IntentID, request.FilePath)
			if err != nil {
				var artifactErr *runner.ArtifactError
				if errors.As(err, &artifactErr) && artifactErr.IntegrityEvent != nil {
					r.reportIntegrity(run, artifactErr.IntegrityEvent)
					return actool.Errorf("Error: isolated Runner reported an environment integrity anomaly; the task has been paused"), nil
				}
				return actool.Errorf("Error: isolated Runner could not provide this artifact"), nil
			}
			defer func() {
				if err := stream.Close(); err != nil {
					log.Printf("[runner-artifact] task %d intent %d: close stream: %v", run.TaskID, run.IntentID, err)
				}
			}()

			r.artifactMu.Lock()
			defer r.artifactMu.Unlock()
			name := request.Filename
			if strings.TrimSpace(name) == "" {
				name = filepath.Base(request.FilePath)
			}
			saved, err := storeArtifactWithDynamicLimits(run.ArtifactDir, name, stream.Size, stream.Body, r.currentArtifactLimits, &r.profileApplyMu)
			if err != nil {
				return actool.Errorf("Error: artifact was not saved: " + err.Error()), nil
			}
			link := fmt.Sprintf("/api/tasks/%d/artifacts/%s", run.TaskID, url.PathEscape(saved.Name))
			return actool.Text(fmt.Sprintf("已保存任务产物：[%s](%s)（%d 字节，SHA-256: `%s`）", saved.Name, link, saved.Size, saved.SHA256)), nil
		},
	})
}

func storeArtifact(dir, requestedName string, size int64, source io.Reader) (savedArtifact, error) {
	return storeArtifactWithLimits(dir, requestedName, size, maxTaskArtifactBytes, maxTaskArtifactFiles, source)
}

func storeArtifactWithLimits(dir, requestedName string, size, maxTotalBytes int64, maxFiles int, source io.Reader) (savedArtifact, error) {
	return storeArtifactWithDynamicLimits(dir, requestedName, size, source, func() (int64, int, error) {
		return maxTotalBytes, maxFiles, nil
	}, nil)
}

func (r *RemoteWorkerCommandRunner) currentArtifactLimits() (int64, int, error) {
	profile, err := r.currentSandboxProfile()
	if err != nil {
		return 0, 0, err
	}
	return int64(profile.ArtifactTotalGiB) << 30, profile.ArtifactMaxFiles, nil
}

func storeArtifactWithDynamicLimits(dir, requestedName string, size int64, source io.Reader, limits func() (int64, int, error), guard sync.Locker) (savedArtifact, error) {
	if strings.TrimSpace(dir) == "" {
		return savedArtifact{}, fmt.Errorf("task artifact directory is unavailable")
	}
	if size < 0 || size > runner.MaxArtifactBytes {
		return savedArtifact{}, fmt.Errorf("file exceeds the %d MiB per-file limit", runner.MaxArtifactBytes>>20)
	}
	if source == nil {
		return savedArtifact{}, fmt.Errorf("artifact stream is unavailable")
	}
	if limits == nil {
		return savedArtifact{}, fmt.Errorf("task artifact quota is unavailable")
	}
	maxTotalBytes, maxFiles, err := limits()
	if err != nil {
		return savedArtifact{}, fmt.Errorf("read task artifact quota: %w", err)
	}
	name := safeArtifactFilename(requestedName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return savedArtifact{}, fmt.Errorf("create task artifact directory: %w", err)
	}
	dirInfo, err := os.Lstat(dir)
	if err != nil || !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 {
		return savedArtifact{}, fmt.Errorf("task artifact path is not a regular directory")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return savedArtifact{}, fmt.Errorf("read task artifact directory: %w", err)
	}
	var total int64
	count := 0
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".artex-artifact-") && strings.HasSuffix(entry.Name(), ".partial") && entry.Type().IsRegular() {
			if err := os.Remove(filepath.Join(dir, entry.Name())); err != nil {
				return savedArtifact{}, fmt.Errorf("remove incomplete task artifact: %w", err)
			}
			continue
		}
		if entry.Type()&os.ModeSymlink != 0 || !entry.Type().IsRegular() {
			return savedArtifact{}, fmt.Errorf("task artifact directory contains a non-regular file")
		}
		info, err := entry.Info()
		if err != nil {
			return savedArtifact{}, fmt.Errorf("inspect existing task artifact: %w", err)
		}
		if info.Size() < 0 || info.Size() > maxTotalBytes || total > maxTotalBytes-info.Size() {
			return savedArtifact{}, fmt.Errorf("task artifact directory exceeds the %d MiB total limit", maxTotalBytes>>20)
		}
		total += info.Size()
		count++
	}
	if maxFiles <= 0 || count >= maxFiles {
		return savedArtifact{}, fmt.Errorf("task artifact directory reached the %d-file limit", maxFiles)
	}
	if total > maxTotalBytes-size {
		return savedArtifact{}, fmt.Errorf("task artifact directory reached the %d MiB total limit", maxTotalBytes>>20)
	}
	name, err = uniqueArtifactFilename(dir, name)
	if err != nil {
		return savedArtifact{}, fmt.Errorf("choose task artifact filename: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".artex-artifact-*.partial")
	if err != nil {
		return savedArtifact{}, fmt.Errorf("create temporary artifact: %w", err)
	}
	tmpClosed := false
	defer func() {
		if !tmpClosed {
			if err := tmp.Close(); err != nil {
				log.Printf("[runner-artifact] close incomplete artifact: %v", err)
			}
		}
	}()
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			if err := os.Remove(tmpName); err != nil && !errors.Is(err, os.ErrNotExist) {
				log.Printf("[runner-artifact] remove incomplete artifact %q: %v", tmpName, err)
			}
		}
	}()
	hash := sha256.New()
	quotaWriter := &artifactQuotaWriter{
		destination: io.MultiWriter(tmp, hash), limits: limits, existingBytes: total, existingFiles: count, expectedSize: size, guard: guard,
	}
	written, err := io.CopyN(quotaWriter, source, size)
	if err != nil || written != size {
		if err == nil {
			err = io.ErrUnexpectedEOF
		}
		return savedArtifact{}, fmt.Errorf("artifact stream ended before the declared size: %w", err)
	}
	if _, err := io.CopyN(io.Discard, source, 1); err != io.EOF {
		if err == nil {
			return savedArtifact{}, fmt.Errorf("artifact stream exceeded the declared size")
		}
		return savedArtifact{}, fmt.Errorf("verify artifact stream end: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return savedArtifact{}, fmt.Errorf("flush artifact: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return savedArtifact{}, fmt.Errorf("close artifact: %w", err)
	}
	tmpClosed = true
	destination := filepath.Join(dir, name)
	if err := os.Link(tmpName, destination); err != nil {
		return savedArtifact{}, fmt.Errorf("commit artifact: %w", err)
	}
	if err := os.Remove(tmpName); err != nil {
		log.Printf("[runner-artifact] task artifact saved but temporary link cleanup failed: %v", err)
	}
	committed = true
	return savedArtifact{Name: name, Size: written, SHA256: hex.EncodeToString(hash.Sum(nil))}, nil
}

type artifactQuotaWriter struct {
	destination   io.Writer
	limits        func() (int64, int, error)
	existingBytes int64
	existingFiles int
	expectedSize  int64
	guard         sync.Locker
}

func (w *artifactQuotaWriter) Write(p []byte) (int, error) {
	if w.guard != nil {
		w.guard.Lock()
		defer w.guard.Unlock()
	}
	maxTotalBytes, maxFiles, err := w.limits()
	if err != nil {
		return 0, fmt.Errorf("read task artifact quota: %w", err)
	}
	if maxFiles <= 0 || w.existingFiles >= maxFiles {
		return 0, fmt.Errorf("task artifact directory reached the %d-file limit", maxFiles)
	}
	if maxTotalBytes < 0 || w.existingBytes > maxTotalBytes || w.expectedSize > maxTotalBytes-w.existingBytes {
		return 0, fmt.Errorf("task artifact directory reached the %d MiB total limit", maxTotalBytes>>20)
	}
	return w.destination.Write(p)
}

func safeArtifactFilename(requested string) string {
	requested = filepath.Base(strings.TrimSpace(requested))
	var out strings.Builder
	for _, ch := range requested {
		switch {
		case ch >= 'a' && ch <= 'z', ch >= 'A' && ch <= 'Z', ch >= '0' && ch <= '9', ch == '.', ch == '-', ch == '_':
			out.WriteRune(ch)
		default:
			out.WriteByte('_')
		}
		if out.Len() >= 120 {
			break
		}
	}
	name := strings.Trim(out.String(), ".-_ ")
	if name == "" {
		return "artifact.bin"
	}
	return name
}

func uniqueArtifactFilename(dir, requested string) (string, error) {
	if _, err := os.Lstat(filepath.Join(dir, requested)); errors.Is(err, os.ErrNotExist) {
		return requested, nil
	} else if err != nil {
		return "", err
	}
	ext := filepath.Ext(requested)
	stem := strings.TrimSuffix(requested, ext)
	for i := 1; ; i++ {
		candidate := fmt.Sprintf("%s-%d%s", stem, i, ext)
		if _, err := os.Lstat(filepath.Join(dir, candidate)); errors.Is(err, os.ErrNotExist) {
			return candidate, nil
		} else if err != nil {
			return "", err
		}
	}
}
