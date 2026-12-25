package runner

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxCommandOutput       = 30000
	defaultScratchTTL      = 24 * time.Hour
	integrityCheckInterval = 250 * time.Millisecond
	taskWorkDrainTimeout   = 5 * time.Second
)

// ServerConfig defines an isolated Runner process. The public key is the only
// trust material it consumes from the control plane.
type ServerConfig struct {
	PublicKeyPath               string
	Workspace                   string
	ProxyAddr                   string
	SocksProxyAddr              string
	ProxyCACert                 string
	EnableEgressCapabilityProxy bool
	SkillsDir                   string
	RequireNonRoot              bool
	RequireReadOnlyRoot         bool
}

// CommandRequest contains an already-authorized command. It has no filesystem
// path, environment map, task store handle, or model credential surface.
type CommandRequest struct {
	Capability string `json:"capability"`
	Command    string `json:"command"`
	TimeoutMS  int    `json:"timeout_ms"`
}

// CommandResponse keeps a bounded output prefix; scratch files need a separate
// transfer path to become persistent task artifacts.
type CommandResponse struct {
	Output         string          `json:"output"`
	ExitCode       int             `json:"exit_code"`
	TimedOut       bool            `json:"timed_out"`
	Truncated      bool            `json:"truncated"`
	IntegrityEvent *IntegrityEvent `json:"integrity_event,omitempty"`
}

type commandOutputBuffer struct {
	mu        sync.Mutex
	data      [maxCommandOutput]byte
	size      int
	truncated bool
}

func (b *commandOutputBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	remaining := len(b.data) - b.size
	if remaining > 0 {
		written := copy(b.data[b.size:], p)
		b.size += written
		if written < len(p) {
			b.truncated = true
		}
	} else if len(p) > 0 {
		b.truncated = true
	}
	return len(p), nil
}

func (b *commandOutputBuffer) snapshot() (string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.data[:b.size]), b.truncated
}

// IntegrityEvent is a short, fixed classification of a Runner self-integrity
// failure. It intentionally excludes command contents and environment values.
type IntegrityEvent struct {
	Type   string `json:"type"`
	Detail string `json:"detail"`
}

// HealthResponse exposes only deployment readiness needed by the control plane.
// It intentionally contains no filesystem path, identity, or credential data.
type HealthResponse struct {
	ProtocolVersion        int  `json:"protocol_version"`
	Ready                  bool `json:"ready"`
	NonRootRequired        bool `json:"non_root_required"`
	ReadOnlyRootRequired   bool `json:"read_only_root_required"`
	RootFilesystemReadOnly bool `json:"root_filesystem_read_only"`
	WorkspaceReady         bool `json:"workspace_ready"`
	// SandboxSupervisor proves the endpoint owns one disposable Runner container
	// per task. A standalone Runner deliberately leaves this false so it cannot
	// satisfy the 蜜罐识别与规避 deployment preflight.
	SandboxSupervisor bool `json:"sandbox_supervisor"`
}

type revokeRequest struct {
	Capability string `json:"capability"`
}

// Server validates capabilities and executes commands only under task-local
// scratch paths. A capability is consumed before execution so transport replay
// cannot launch the same command twice while this Runner remains alive.
type Server struct {
	publicKey             ed25519.PublicKey
	workspace             string
	proxyAddr             string
	socksProxyAddr        string
	proxyCA               string
	egressCapabilityProxy bool
	skillsDir             string
	requireNonRoot        bool
	requireReadOnlyRoot   bool

	mu           sync.Mutex
	used         map[string]int64
	fileAppendMu sync.Mutex
	// revoked stores the newest revocation cutoff by task. A newly issued
	// capability naturally re-enables an explicitly resumed task.
	revoked map[int64]int64
	paused  map[int64]bool
	// 仅在清理旧工作时保留，后到的暂停、撤销或关闭会使这次恢复失效。
	resumeInterrupted map[int64]bool
	active            map[int64]map[*exec.Cmd]struct{}
	activeHTTP        map[int64]map[*activeHTTPRequest]struct{}
	scratchTTL        time.Duration
}

// NewServer constructs a Runner HTTP handler. Production callers must require
// a non-root uid; tests may opt out to remain portable.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.RequireNonRoot && os.Geteuid() == 0 {
		return nil, fmt.Errorf("runner refuses to start as root")
	}
	if cfg.RequireReadOnlyRoot {
		readOnly, err := rootFilesystemReadOnly()
		if err != nil {
			return nil, fmt.Errorf("validate runner root filesystem: %w", err)
		}
		if !readOnly {
			return nil, fmt.Errorf("runner refuses to start with a writable root filesystem")
		}
	}
	if strings.TrimSpace(cfg.Workspace) == "" {
		return nil, fmt.Errorf("runner workspace is required")
	}
	workspace, err := filepath.Abs(cfg.Workspace)
	if err != nil {
		return nil, fmt.Errorf("resolve runner workspace: %w", err)
	}
	if err := ensureNonSymlink(workspace); err != nil {
		return nil, fmt.Errorf("validate runner workspace: %w", err)
	}
	tasksRoot := filepath.Join(workspace, "tasks")
	if err := ensureNonSymlink(tasksRoot); err != nil {
		return nil, fmt.Errorf("validate runner task workspace: %w", err)
	}
	if err := os.MkdirAll(tasksRoot, 0o700); err != nil {
		return nil, fmt.Errorf("create runner workspace: %w", err)
	}
	if err := ensureNonSymlink(workspace); err != nil {
		return nil, fmt.Errorf("validate runner workspace: %w", err)
	}
	if err := ensureNonSymlink(tasksRoot); err != nil {
		return nil, fmt.Errorf("validate runner task workspace: %w", err)
	}
	proxyAddr := strings.TrimSpace(cfg.ProxyAddr)
	proxyCA := strings.TrimSpace(cfg.ProxyCACert)
	skillsDir := strings.TrimSpace(cfg.SkillsDir)
	if skillsDir != "" && !filepath.IsAbs(skillsDir) {
		return nil, fmt.Errorf("runner skills directory must be absolute")
	}
	if proxyAddr != "" {
		u, err := url.Parse(proxyAddr)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5") {
			return nil, fmt.Errorf("runner proxy must be an http, https, or socks5 URL with a host")
		}
	}
	if proxyCA != "" {
		if proxyAddr == "" {
			return nil, fmt.Errorf("runner proxy CA requires runner proxy")
		}
		info, err := os.Stat(proxyCA)
		if err != nil {
			return nil, fmt.Errorf("runner proxy CA is unavailable: %w", err)
		}
		if info.IsDir() {
			return nil, fmt.Errorf("runner proxy CA must be a file")
		}
	}
	socksProxy := strings.TrimSpace(cfg.SocksProxyAddr)
	if socksProxy != "" {
		if _, err := runnerSOCKSConfig(socksProxy); err != nil {
			return nil, err
		}
	}
	publicKey, err := loadPublicKey(cfg.PublicKeyPath)
	if err != nil {
		return nil, fmt.Errorf("load runner public key: %w", err)
	}
	return &Server{publicKey: publicKey, workspace: workspace, proxyAddr: proxyAddr, socksProxyAddr: socksProxy, proxyCA: proxyCA, egressCapabilityProxy: cfg.EnableEgressCapabilityProxy, skillsDir: skillsDir, requireNonRoot: cfg.RequireNonRoot, requireReadOnlyRoot: cfg.RequireReadOnlyRoot,
		used: make(map[string]int64), revoked: make(map[int64]int64), paused: make(map[int64]bool), active: make(map[int64]map[*exec.Cmd]struct{}), activeHTTP: make(map[int64]map[*activeHTTPRequest]struct{}), scratchTTL: defaultScratchTTL}, nil
}

// ResumeFrozenTaskPath 仅由 Supervisor 在确认容器从冻结状态解冻后使用。
// 独立路径让不支持清理旧工作的旧版 Runner 明确拒绝该请求。
const ResumeFrozenTaskPath = "/v1/tasks/resume-frozen"

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.URL.Path == "/health" {
		s.health(w)
		return
	}
	if r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	defer r.Body.Close()
	switch r.URL.Path {
	case "/v1/commands":
		s.command(w, r)
	case "/v1/files":
		s.file(w, r)
	case "/v1/artifacts":
		s.artifact(w, r)
	case "/v1/http":
		s.httpRequest(w, r)
	case "/v1/probe":
		s.tcpProbe(w, r)
	case "/v1/tasks/revoke":
		s.revoke(w, r)
	case "/v1/tasks/pause":
		s.pauseTask(w, r)
	case "/v1/tasks/resume", ResumeFrozenTaskPath:
		s.resumeTask(w, r)
	case "/v1/tasks/close":
		s.closeTask(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) health(w http.ResponseWriter) {
	workspaceReady := s.workspaceIntegrityEvent() == nil
	nonRoot := os.Geteuid() != 0
	rootReadOnly, _ := rootFilesystemReadOnly()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(HealthResponse{
		ProtocolVersion:        ProtocolVersion,
		Ready:                  s.requireNonRoot && nonRoot && s.requireReadOnlyRoot && rootReadOnly && workspaceReady,
		NonRootRequired:        s.requireNonRoot,
		ReadOnlyRootRequired:   s.requireReadOnlyRoot,
		RootFilesystemReadOnly: rootReadOnly,
		WorkspaceReady:         workspaceReady,
	})
}

func (s *Server) command(w http.ResponseWriter, r *http.Request) {
	var request CommandRequest
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		http.Error(w, "invalid command request", http.StatusBadRequest)
		return
	}
	claim, err := verifyCapability(s.publicKey, request.Capability, time.Now())
	if err != nil || claim.Operation != operationCommand {
		http.Error(w, "invalid command capability", http.StatusUnauthorized)
		return
	}
	requestHash, err := commandRequestHash(request)
	if err != nil || !capabilityBindsRequest(claim, requestHash) {
		http.Error(w, "invalid command capability", http.StatusUnauthorized)
		return
	}
	if !s.consume(claim, time.Now()) {
		http.Error(w, "runner capability already used or revoked", http.StatusConflict)
		return
	}
	response, err := s.runCommand(r.Context(), claim, request)
	if err != nil {
		http.Error(w, "runner command could not start", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response)
}

func (s *Server) revoke(w http.ResponseWriter, r *http.Request) {
	var request revokeRequest
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		http.Error(w, "invalid revocation request", http.StatusBadRequest)
		return
	}
	claim, err := verifyCapability(s.publicKey, request.Capability, time.Now())
	if err != nil || claim.Operation != operationRevokeTask {
		http.Error(w, "invalid revocation capability", http.StatusUnauthorized)
		return
	}
	if !s.consume(claim, time.Now()) {
		http.Error(w, "runner capability already used or revoked", http.StatusConflict)
		return
	}
	s.revokeTask(claim.TaskID, time.Now().UnixNano())
	if err := s.waitForTaskIdle(r.Context(), claim.TaskID, taskWorkDrainTimeout); err != nil {
		http.Error(w, "runner task work did not stop", http.StatusConflict)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) pauseTask(w http.ResponseWriter, r *http.Request) {
	var request revokeRequest
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		http.Error(w, "invalid pause request", http.StatusBadRequest)
		return
	}
	claim, err := verifyCapability(s.publicKey, request.Capability, time.Now())
	if err != nil || claim.Operation != operationPauseTask {
		http.Error(w, "invalid pause capability", http.StatusUnauthorized)
		return
	}
	if !s.consume(claim, time.Now()) {
		http.Error(w, "runner capability already used or revoked", http.StatusConflict)
		return
	}
	s.revokeTask(claim.TaskID, time.Now().UnixNano())
	if err := s.waitForTaskIdle(r.Context(), claim.TaskID, taskWorkDrainTimeout); err != nil {
		http.Error(w, "runner task work did not stop", http.StatusConflict)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) resumeTask(w http.ResponseWriter, r *http.Request) {
	var request revokeRequest
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		http.Error(w, "invalid resume request", http.StatusBadRequest)
		return
	}
	claim, err := verifyCapability(s.publicKey, request.Capability, time.Now())
	if err != nil || claim.Operation != operationResumeTask {
		http.Error(w, "invalid resume capability", http.StatusUnauthorized)
		return
	}
	drain, accepted := s.beginResume(claim, r.URL.Path == ResumeFrozenTaskPath)
	if !accepted {
		http.Error(w, "runner capability already used or revoked", http.StatusConflict)
		return
	}
	if drain {
		s.revokeTask(claim.TaskID, time.Now().UnixNano())
		err := s.waitForTaskIdle(r.Context(), claim.TaskID, taskWorkDrainTimeout)
		s.mu.Lock()
		interrupted := s.resumeInterrupted[claim.TaskID] || err != nil || r.Context().Err() != nil || s.taskHasActiveWorkLocked(claim.TaskID)
		delete(s.resumeInterrupted, claim.TaskID)
		if !interrupted {
			s.paused[claim.TaskID] = false
		}
		s.mu.Unlock()
		if interrupted {
			http.Error(w, "runner task resume interrupted or work did not stop", http.StatusConflict)
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) beginResume(claim Capability, thawed bool) (drain, accepted bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, busy := s.resumeInterrupted[claim.TaskID]; busy || !s.consumeLocked(claim, time.Now()) {
		return false, false
	}
	// 没有发生冻结时重复恢复无需中断正常工作。Docker 单独冻结时不能依赖本地暂停标志。
	if !thawed && !s.paused[claim.TaskID] {
		return false, true
	}
	if s.resumeInterrupted == nil {
		s.resumeInterrupted = make(map[int64]bool)
	}
	s.resumeInterrupted[claim.TaskID] = false
	s.paused[claim.TaskID] = true
	return true, true
}

func (s *Server) closeTask(w http.ResponseWriter, r *http.Request) {
	var request revokeRequest
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		http.Error(w, "invalid close request", http.StatusBadRequest)
		return
	}
	claim, err := verifyCapability(s.publicKey, request.Capability, time.Now())
	if err != nil || claim.Operation != operationCloseTask {
		http.Error(w, "invalid close capability", http.StatusUnauthorized)
		return
	}
	if !s.consume(claim, time.Now()) {
		http.Error(w, "runner capability already used or revoked", http.StatusConflict)
		return
	}
	if err := s.destroyTaskScratch(claim.TaskID, time.Now()); err != nil {
		http.Error(w, "runner task close failed", http.StatusConflict)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) consume(claim Capability, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.consumeLocked(claim, now)
}

func (s *Server) consumeLocked(claim Capability, now time.Time) bool {
	for id, expiresAt := range s.used {
		if expiresAt <= now.UnixNano() {
			delete(s.used, id)
		}
	}
	if cutoff := s.revoked[claim.TaskID]; cutoff >= claim.IssuedAt {
		return false
	}
	if _, exists := s.used[claim.ID]; exists {
		return false
	}
	if s.paused[claim.TaskID] && claim.Operation != operationPauseTask && claim.Operation != operationResumeTask &&
		claim.Operation != operationRevokeTask && claim.Operation != operationCloseTask {
		return false
	}
	switch claim.Operation {
	case operationPauseTask:
		s.paused[claim.TaskID] = true
		fallthrough
	case operationRevokeTask, operationCloseTask:
		if _, busy := s.resumeInterrupted[claim.TaskID]; busy {
			s.resumeInterrupted[claim.TaskID] = true
		}
	}
	s.used[claim.ID] = claim.ExpiresAt
	return true
}

func (s *Server) taskPaused(taskID int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.paused[taskID]
}

func (s *Server) waitForTaskIdle(ctx context.Context, taskID int64, timeout time.Duration) error {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		if !s.taskHasActiveWork(taskID) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return fmt.Errorf("task work drain timed out")
		case <-ticker.C:
		}
	}
}

func (s *Server) taskHasActiveWorkLocked(taskID int64) bool {
	return len(s.active[taskID]) > 0 || len(s.activeHTTP[taskID]) > 0
}

// 暂停可能发生在签名验证和启动进程之间。必须先检查，且撤销不能漏掉刚启动的进程。
func (s *Server) startTaskCommand(ctx context.Context, claim Capability, cmd *exec.Cmd) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if cutoff := s.revoked[claim.TaskID]; s.paused[claim.TaskID] || cutoff >= claim.IssuedAt {
		return fmt.Errorf("runner task has been paused or revoked")
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	if s.active[claim.TaskID] == nil {
		s.active[claim.TaskID] = make(map[*exec.Cmd]struct{})
	}
	s.active[claim.TaskID][cmd] = struct{}{}
	return nil
}

func (s *Server) untrackCommand(taskID int64, cmd *exec.Cmd) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if commands := s.active[taskID]; commands != nil {
		delete(commands, cmd)
		if len(commands) == 0 {
			delete(s.active, taskID)
		}
	}
}

func (s *Server) revokeTask(taskID, cutoff int64) {
	s.mu.Lock()
	if cutoff > s.revoked[taskID] {
		s.revoked[taskID] = cutoff
	}
	commands := make([]*exec.Cmd, 0, len(s.active[taskID]))
	for cmd := range s.active[taskID] {
		commands = append(commands, cmd)
	}
	httpRequests := make([]*activeHTTPRequest, 0, len(s.activeHTTP[taskID]))
	for request := range s.activeHTTP[taskID] {
		httpRequests = append(httpRequests, request)
	}
	s.mu.Unlock()
	for _, cmd := range commands {
		stopCommandGroup(cmd)
	}
	for _, request := range httpRequests {
		request.cancel()
	}
}

func (s *Server) destroyTaskScratch(taskID int64, now time.Time) error {
	s.revokeTask(taskID, now.UnixNano())
	deadline := now.Add(5 * time.Second)
	for s.taskHasActiveWork(taskID) {
		if time.Now().After(deadline) {
			return fmt.Errorf("task work did not stop")
		}
		time.Sleep(10 * time.Millisecond)
	}
	root, err := s.taskScratch(taskID, 0)
	if err != nil {
		return err
	}
	if err := ensureNonSymlink(filepath.Dir(root)); err != nil {
		return err
	}
	if err := ensureNonSymlink(root); err != nil {
		return err
	}
	if err := os.RemoveAll(root); err != nil {
		return fmt.Errorf("remove task scratch: %w", err)
	}
	return nil
}

func (s *Server) taskHasActiveWork(taskID int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.active[taskID]) > 0 || len(s.activeHTTP[taskID]) > 0
}

func (s *Server) taskScratch(taskID, intentID int64) (string, error) {
	if taskID <= 0 || intentID < 0 {
		return "", fmt.Errorf("invalid runner task scratch identifier")
	}
	workspace, err := filepath.Abs(s.workspace)
	if err != nil {
		return "", fmt.Errorf("resolve runner workspace: %w", err)
	}
	tasksRoot := filepath.Join(workspace, "tasks")
	taskRoot := filepath.Join(tasksRoot, strconv.FormatInt(taskID, 10))
	if !pathInside(tasksRoot, taskRoot) {
		return "", fmt.Errorf("runner task scratch escapes root")
	}
	if intentID == 0 {
		return taskRoot, nil
	}
	intentRoot := filepath.Join(taskRoot, "i"+strconv.FormatInt(intentID, 10))
	if !pathInside(taskRoot, intentRoot) {
		return "", fmt.Errorf("runner intent scratch escapes root")
	}
	return intentRoot, nil
}

func pathInside(root, candidate string) bool {
	rel, err := filepath.Rel(root, candidate)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func ensureNonSymlink(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("runner scratch path is a symlink")
	}
	return nil
}

func (s *Server) cleanupExpiredScratch(now time.Time) {
	if s.scratchTTL <= 0 {
		return
	}
	tasksRoot, err := filepath.Abs(filepath.Join(s.workspace, "tasks"))
	if err != nil || ensureNonSymlink(tasksRoot) != nil {
		return
	}
	entries, err := os.ReadDir(tasksRoot)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		taskID, parseErr := strconv.ParseInt(entry.Name(), 10, 64)
		if parseErr != nil || taskID <= 0 || s.taskHasActiveWork(taskID) {
			continue
		}
		path := filepath.Join(tasksRoot, entry.Name())
		info, statErr := os.Stat(path)
		if statErr != nil || now.Sub(info.ModTime()) < s.scratchTTL {
			continue
		}
		if err := ensureNonSymlink(path); err == nil {
			_ = os.RemoveAll(path)
		}
	}
}

func (s *Server) runCommand(ctx context.Context, claim Capability, request CommandRequest) (CommandResponse, error) {
	if strings.TrimSpace(request.Command) == "" {
		return CommandResponse{}, fmt.Errorf("command is required")
	}
	if event := s.integrityEvent(); event != nil {
		return CommandResponse{IntegrityEvent: event}, nil
	}
	timeout := 120 * time.Second
	if request.TimeoutMS > 0 {
		timeout = time.Duration(request.TimeoutMS) * time.Millisecond
		if timeout > 600*time.Second {
			timeout = 600 * time.Second
		}
	}
	s.cleanupExpiredScratch(time.Now())
	workDir, scratchErr := s.prepareIntentScratch(claim.TaskID, claim.IntentID)
	if scratchErr != nil {
		return CommandResponse{}, scratchErr
	}
	tempDir := filepath.Join(workDir, ".runner-tmp")
	if err := os.MkdirAll(tempDir, 0o700); err != nil {
		return CommandResponse{}, err
	}
	_ = os.Chtimes(filepath.Dir(workDir), time.Now(), time.Now())
	commandCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.Command("/bin/sh", "-c", request.Command)
	cmd.Dir = workDir
	cmd.Env = runnerEnv(workDir, tempDir, s.proxyAddr, s.proxyCA, s.skillsDir, s.socksProxyAddr)
	if s.socksProxyAddr != "" {
		proxyConfig, err := runnerSOCKSConfig(s.socksProxyAddr)
		if err != nil {
			return CommandResponse{}, err
		}
		proxyPath := filepath.Join(tempDir, "proxychains.conf")
		if err := os.WriteFile(proxyPath, []byte(proxyConfig), 0o600); err != nil {
			return CommandResponse{}, fmt.Errorf("prepare TCP proxy configuration: %w", err)
		}
		cmd.Env = append(cmd.Env, "ARTEX_TCP_PROXY_CONFIG="+proxyPath)
	}
	prepareCommandGroup(cmd)
	var output commandOutputBuffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := s.startTaskCommand(commandCtx, claim, cmd); err != nil {
		return CommandResponse{}, err
	}
	defer s.untrackCommand(claim.TaskID, cmd)
	wait := make(chan error, 1)
	go func() { wait <- cmd.Wait() }()
	finish := func(err error, detected *IntegrityEvent) (CommandResponse, error) {
		text, truncated := output.snapshot()
		response := CommandResponse{Output: text, Truncated: truncated}
		if detected != nil {
			response.IntegrityEvent = detected
			return response, nil
		}
		if event := s.integrityEvent(); event != nil {
			response.IntegrityEvent = event
			return response, nil
		}
		if errors.Is(commandCtx.Err(), context.DeadlineExceeded) {
			response.TimedOut = true
			return response, nil
		}
		if err == nil {
			return response, nil
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			response.ExitCode = exitErr.ExitCode()
			return response, nil
		}
		return CommandResponse{}, err
	}
	integrityTicker := time.NewTicker(integrityCheckInterval)
	defer integrityTicker.Stop()
	for {
		select {
		case err := <-wait:
			return finish(err, nil)
		case <-commandCtx.Done():
			stopCommandGroup(cmd)
			return finish(<-wait, nil)
		case <-integrityTicker.C:
			if event := s.integrityEvent(); event != nil {
				stopCommandGroup(cmd)
				return finish(<-wait, event)
			}
		}
	}
}

func (s *Server) integrityEvent() *IntegrityEvent {
	if s.requireNonRoot && os.Geteuid() == 0 {
		return &IntegrityEvent{Type: "runner_uid_invalid", Detail: "classification=effective_uid_root"}
	}
	if s.requireReadOnlyRoot {
		readOnly, err := rootFilesystemReadOnly()
		if err != nil {
			return &IntegrityEvent{Type: "runner_rootfs_invalid", Detail: "classification=rootfs_state_unavailable"}
		}
		if !readOnly {
			return &IntegrityEvent{Type: "runner_rootfs_invalid", Detail: "classification=rootfs_writable"}
		}
	}
	return s.workspaceIntegrityEvent()
}

func (s *Server) workspaceIntegrityEvent() *IntegrityEvent {
	for _, path := range []string{s.workspace, filepath.Join(s.workspace, "tasks")} {
		info, err := os.Lstat(path)
		if err != nil {
			return &IntegrityEvent{Type: "runner_workspace_invalid", Detail: "classification=workspace_unavailable"}
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return &IntegrityEvent{Type: "runner_workspace_symlink", Detail: "classification=workspace_symlink"}
		}
		if !info.IsDir() {
			return &IntegrityEvent{Type: "runner_workspace_invalid", Detail: "classification=workspace_not_directory"}
		}
	}
	return nil
}

func runnerEnv(workDir, tempDir, proxyAddr, proxyCA, skillsDir, socksProxyAddr string) []string {
	env := []string{
		"HOME=" + workDir,
		"TMPDIR=" + tempDir,
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"LANG=C.UTF-8",
		"LC_ALL=C.UTF-8",
	}
	if skillsDir != "" {
		env = append(env, "ARTEX_SKILL_DIR="+skillsDir)
	}
	if socksProxyAddr != "" {
		env = append(env, "ALL_PROXY="+socksProxyAddr, "all_proxy="+socksProxyAddr)
	} else if proxyAddr != "" {
		env = append(env, "ALL_PROXY="+proxyAddr, "all_proxy="+proxyAddr)
	}
	if proxyAddr == "" {
		return env
	}
	env = append(env,
		"HTTP_PROXY="+proxyAddr, "HTTPS_PROXY="+proxyAddr,
		"http_proxy="+proxyAddr, "https_proxy="+proxyAddr,
		"NODE_USE_ENV_PROXY=1",
	)
	if proxyCA != "" {
		env = append(env,
			"SSL_CERT_FILE="+proxyCA, "CURL_CA_BUNDLE="+proxyCA,
			"REQUESTS_CA_BUNDLE="+proxyCA, "GIT_SSL_CAINFO="+proxyCA,
			"NODE_EXTRA_CA_CERTS="+proxyCA,
		)
	}
	return env
}
