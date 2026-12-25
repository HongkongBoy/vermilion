package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	fileOperationRead   = "read"
	fileOperationWrite  = "write"
	fileOperationAppend = "append"
	fileOperationEdit   = "edit"
	fileOperationList   = "list"
	maxRunnerFileBytes  = 4 << 20
	maxRunnerLineBytes  = 2000
)

// FileRequest is a scratch-local file request. Paths are always relative to
// the task/intent scratch selected by its signed capability.
type FileRequest struct {
	Capability   string `json:"capability"`
	Operation    string `json:"operation"`
	Path         string `json:"path"`
	Content      string `json:"content,omitempty"`
	ExpectedSize int64  `json:"expected_size,omitempty"`
	OldString    string `json:"old_string,omitempty"`
	NewString    string `json:"new_string,omitempty"`
	ReplaceAll   bool   `json:"replace_all,omitempty"`
	Offset       int    `json:"offset,omitempty"`
	Limit        int    `json:"limit,omitempty"`
}

// FileResponse is intentionally text-only so no Runner filesystem details are
// reflected into a control-plane error. Integrity failures use fixed labels.
type FileResponse struct {
	Output         string          `json:"output"`
	IsError        bool            `json:"is_error"`
	IntegrityEvent *IntegrityEvent `json:"integrity_event,omitempty"`
}

func (s *Server) file(w http.ResponseWriter, r *http.Request) {
	var request FileRequest
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		httpError(w, "invalid file request", 400)
		return
	}
	claim, err := verifyCapability(s.publicKey, request.Capability, time.Now())
	if err != nil || claim.Operation != operationFile {
		httpError(w, "invalid file capability", 401)
		return
	}
	requestHash, err := fileRequestHash(request)
	if err != nil || !capabilityBindsRequest(claim, requestHash) {
		httpError(w, "invalid file capability", 401)
		return
	}
	if !s.consume(claim, time.Now()) {
		httpError(w, "runner capability already used or revoked", 409)
		return
	}
	if event := s.integrityEvent(); event != nil {
		writeFileResponse(w, FileResponse{IntegrityEvent: event})
		return
	}
	writeFileResponse(w, s.runFile(r.Context(), claim, request))
}

func writeFileResponse(w http.ResponseWriter, response FileResponse) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response)
}

// httpError deliberately keeps protocol errors constant: absolute scratch paths
// and host-side error details must never travel back through the Worker.
func httpError(w http.ResponseWriter, message string, status int) {
	w.WriteHeader(status)
	_, _ = w.Write([]byte(message))
}

func (s *Server) runFile(_ context.Context, claim Capability, request FileRequest) FileResponse {
	switch request.Operation {
	case fileOperationRead:
		return s.readFile(claim, request)
	case fileOperationWrite:
		return s.writeFile(claim, request)
	case fileOperationAppend:
		return s.appendFile(claim, request)
	case fileOperationEdit:
		return s.editFile(claim, request)
	case fileOperationList:
		return s.listFiles(claim, request)
	default:
		return fileError("Error: unsupported scratch file operation")
	}
}

func (s *Server) appendFile(claim Capability, request FileRequest) FileResponse {
	if request.ExpectedSize < 0 || request.Content == "" || len(request.Content) > maxRunnerFileBytes {
		return fileError("Error: append request is invalid or exceeds the isolated Runner file limit")
	}
	_, path, err := s.resolveFilePath(claim, request.Path, false, true)
	if err != nil {
		return fileError(err.Error())
	}
	s.fileAppendMu.Lock()
	defer s.fileAppendMu.Unlock()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fileError("Error creating scratch directory")
	}
	if err := s.ensureScratchPathNoSymlink(claim, path); err != nil {
		return fileError(err.Error())
	}

	info, err := os.Stat(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fileError("Error inspecting scratch file")
	}
	currentSize := int64(0)
	if err == nil {
		if info.IsDir() {
			return fileError("Error: requested path is an existing directory, not a file")
		}
		currentSize = info.Size()
	}
	content := []byte(request.Content)
	if currentSize == request.ExpectedSize {
		if currentSize > maxRunnerFileBytes-int64(len(content)) {
			return fileError("Error: isolated Runner file exceeds the 4 MiB limit")
		}
		file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return fileError("Error writing requested file")
		}
		written, writeErr := file.Write(content)
		if writeErr == nil && written != len(content) {
			writeErr = io.ErrShortWrite
		}
		if writeErr == nil {
			writeErr = file.Sync()
		}
		closeErr := file.Close()
		if writeErr != nil || closeErr != nil {
			return fileError("Error writing requested file")
		}
		return FileResponse{Output: fmt.Sprintf("Appended %s (%d bytes)", request.Path, len(content))}
	}
	if currentSize == request.ExpectedSize+int64(len(content)) {
		file, openErr := os.Open(path)
		if openErr == nil {
			defer file.Close()
			last := make([]byte, len(content))
			if _, readErr := file.ReadAt(last, request.ExpectedSize); readErr == nil && bytes.Equal(last, content) {
				return FileResponse{Output: fmt.Sprintf("Already appended %s (%d bytes)", request.Path, len(content))}
			}
		}
	}
	return fileError("Error: scratch file size changed before append")
}

func (s *Server) readFile(claim Capability, request FileRequest) FileResponse {
	_, path, err := s.resolveFilePath(claim, request.Path, false, false)
	if err != nil {
		return fileError(err.Error())
	}
	info, err := os.Stat(path)
	if err != nil {
		return fileError("Error reading requested file")
	}
	if info.IsDir() {
		return fileError("Error: requested path is a directory; use LS")
	}
	if info.Size() > maxRunnerFileBytes {
		return fileError("Error: requested file exceeds the isolated Runner read limit")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fileError("Error reading requested file")
	}
	if runnerFileBinary(data) {
		return FileResponse{Output: fmt.Sprintf("[binary file not shown — %d bytes]", len(data))}
	}
	lines := strings.Split(string(data), "\n")
	start := 0
	if request.Offset > 0 {
		start = request.Offset - 1
	}
	if start > len(lines) {
		start = len(lines)
	}
	limit := request.Limit
	if limit <= 0 {
		limit = 2000
	}
	end := start + limit
	if end > len(lines) {
		end = len(lines)
	}
	var out strings.Builder
	for i := start; i < end; i++ {
		line := lines[i]
		if len(line) > maxRunnerLineBytes {
			line = line[:maxRunnerLineBytes] + "… [line truncated]"
		}
		next := fmt.Sprintf("%6d\t%s\n", i+1, line)
		if out.Len()+len(next) > maxCommandOutput {
			out.WriteString(fmt.Sprintf("\n... [Read truncated. Continue with Read offset=%d.] ...", i+1))
			return FileResponse{Output: out.String()}
		}
		out.WriteString(next)
	}
	if out.Len() == 0 {
		if len(data) == 0 {
			return FileResponse{Output: "(file is empty)"}
		}
		return FileResponse{Output: "(no lines in the requested range)"}
	}
	return FileResponse{Output: out.String()}
}

func (s *Server) writeFile(claim Capability, request FileRequest) FileResponse {
	_, path, err := s.resolveFilePath(claim, request.Path, false, true)
	if err != nil {
		return fileError(err.Error())
	}
	existed := false
	if info, statErr := os.Stat(path); statErr == nil {
		if info.IsDir() {
			return fileError("Error: requested path is an existing directory, not a file")
		}
		existed = true
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fileError("Error creating scratch directory")
	}
	if err := s.ensureScratchPathNoSymlink(claim, path); err != nil {
		return fileError(err.Error())
	}
	if err := os.WriteFile(path, []byte(request.Content), 0o600); err != nil {
		return fileError("Error writing requested file")
	}
	verb := "Created"
	if existed {
		verb = "Overwrote"
	}
	return FileResponse{Output: fmt.Sprintf("%s %s (%d bytes)", verb, request.Path, len(request.Content))}
}

func (s *Server) editFile(claim Capability, request FileRequest) FileResponse {
	if request.OldString == request.NewString {
		return fileError("Error: old_string and new_string are identical")
	}
	_, path, err := s.resolveFilePath(claim, request.Path, false, false)
	if err != nil {
		return fileError(err.Error())
	}
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return fileError("Error reading requested file")
	}
	if info.Size() > maxRunnerFileBytes {
		return fileError("Error: requested file exceeds the isolated Runner read limit")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fileError("Error reading requested file")
	}
	content := string(data)
	count := strings.Count(content, request.OldString)
	if count == 0 {
		return fileError("Error: old_string not found in requested file")
	}
	if count > 1 && !request.ReplaceAll {
		return fileError(fmt.Sprintf("Error: old_string is not unique (%d matches); add context or set replace_all", count))
	}
	updated := strings.Replace(content, request.OldString, request.NewString, 1)
	if request.ReplaceAll {
		updated = strings.ReplaceAll(content, request.OldString, request.NewString)
	}
	if err := os.WriteFile(path, []byte(updated), 0o600); err != nil {
		return fileError("Error writing requested file")
	}
	return FileResponse{Output: fmt.Sprintf("Edited %s (%d replacement(s))", request.Path, count)}
}

func (s *Server) listFiles(claim Capability, request FileRequest) FileResponse {
	_, path, err := s.resolveFilePath(claim, request.Path, true, false)
	if err != nil {
		return fileError(err.Error())
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return fileError("Error listing requested directory")
	}
	if len(entries) == 0 {
		return FileResponse{Output: "(empty directory)"}
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir() != entries[j].IsDir() {
			return entries[i].IsDir()
		}
		return entries[i].Name() < entries[j].Name()
	})
	var out strings.Builder
	for _, entry := range entries {
		line := ""
		if entry.IsDir() {
			line = entry.Name() + "/\n"
		} else {
			size := int64(0)
			if info, infoErr := entry.Info(); infoErr == nil {
				size = info.Size()
			}
			line = fmt.Sprintf("%s\t%d bytes\n", entry.Name(), size)
		}
		if out.Len()+len(line) > maxCommandOutput {
			out.WriteString("... [LS truncated in isolated Runner] ...")
			break
		}
		out.WriteString(line)
	}
	return FileResponse{Output: out.String()}
}

func (s *Server) resolveFilePath(claim Capability, requested string, allowRoot, createScratch bool) (string, string, error) {
	root, err := s.validateIntentScratch(claim.TaskID, claim.IntentID)
	if err != nil {
		return "", "", err
	}
	if createScratch {
		if root, err = s.prepareIntentScratch(claim.TaskID, claim.IntentID); err != nil {
			return "", "", err
		}
	}
	if requested == "" && allowRoot {
		return root, root, nil
	}
	if requested == "" || filepath.IsAbs(requested) {
		return "", "", fmt.Errorf("Error: scratch file paths must be relative")
	}
	clean := filepath.Clean(requested)
	if clean == "." && allowRoot {
		return root, root, nil
	}
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
		return "", "", fmt.Errorf("Error: scratch file path escapes its task boundary")
	}
	path := filepath.Join(root, clean)
	if !pathInside(root, path) {
		return "", "", fmt.Errorf("Error: scratch file path escapes its task boundary")
	}
	if err := s.ensureScratchPathNoSymlink(claim, path); err != nil {
		return "", "", err
	}
	return root, path, nil
}

func (s *Server) validateIntentScratch(taskID, intentID int64) (string, error) {
	root, err := s.taskScratch(taskID, intentID)
	if err != nil {
		return "", err
	}
	taskRoot, err := s.taskScratch(taskID, 0)
	if err != nil {
		return "", err
	}
	for _, path := range []string{s.workspace, filepath.Join(s.workspace, "tasks"), taskRoot, root} {
		if err := ensureNonSymlink(path); err != nil {
			return "", fmt.Errorf("Error: isolated scratch integrity check failed")
		}
	}
	return root, nil
}

func (s *Server) prepareIntentScratch(taskID, intentID int64) (string, error) {
	root, err := s.validateIntentScratch(taskID, intentID)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", fmt.Errorf("Error preparing isolated scratch")
	}
	return s.validateIntentScratch(taskID, intentID)
}

func (s *Server) ensureScratchPathNoSymlink(claim Capability, candidate string) error {
	root, err := s.validateIntentScratch(claim.TaskID, claim.IntentID)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(root, candidate)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return fmt.Errorf("Error: scratch file path escapes its task boundary")
	}
	current := root
	if rel == "." {
		return nil
	}
	for _, segment := range strings.Split(rel, string(os.PathSeparator)) {
		current = filepath.Join(current, segment)
		if err := ensureNonSymlink(current); err != nil {
			return fmt.Errorf("Error: isolated scratch integrity check failed")
		}
	}
	return nil
}

func runnerFileBinary(data []byte) bool {
	limit := len(data)
	if limit > 8000 {
		limit = 8000
	}
	for _, value := range data[:limit] {
		if value == 0 {
			return true
		}
	}
	return false
}

func fileError(message string) FileResponse { return FileResponse{Output: message, IsError: true} }
