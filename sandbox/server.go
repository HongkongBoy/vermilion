package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"time"

	"vermilion/runner"
)

const (
	maxRunnerRequestBytes  = 1 << 20
	maxRunnerResponseBytes = 32 << 20
)

// TaskRunnerResolver maps a verified task ID to its disposable Runner. The
// Supervisor owns this mapping; callers cannot nominate an arbitrary endpoint.
type TaskRunnerResolver interface {
	Ensure(context.Context, int64) (string, error)
	Lookup(context.Context, int64) (string, bool, error)
	Stop(context.Context, int64, string) error
	Ready(context.Context) error
}

type taskRunnerProfileResolver interface {
	EnsureWithProfile(context.Context, int64, runner.SandboxProfile) (string, error)
}

type taskRunnerProfileUpdater interface {
	UpdateSandboxProfile(context.Context, int64, runner.SandboxProfile) (bool, error)
}

type taskRunnerLifecycleController interface {
	Pause(context.Context, int64) error
	Resume(context.Context, int64) error
}

type taskRunnerContainerState struct {
	Exists      bool
	Running     bool
	Paused      bool
	containerID string
}

type taskRunnerStateResolver interface {
	TaskRunnerState(context.Context, int64) (taskRunnerContainerState, error)
}

type taskRunnerResume struct {
	initial taskRunnerContainerState
	holdID  string
}

type taskRunnerConditionalResumer interface {
	resumeFromState(context.Context, int64, taskRunnerContainerState) (taskRunnerResume, error)
	confirmRunnerResume(context.Context, int64, taskRunnerResume, string) error
}

// TaskRunnerMetricsProvider is optional because non-Docker test resolvers only
// implement the execution boundary. Production Supervisor deployments provide it.
type TaskRunnerMetricsProvider interface {
	SandboxMetrics(context.Context) (runner.SandboxMetrics, error)
}

// Server is the narrow Supervisor gateway. It handles only the existing Runner
// protocol and requires a control-plane-signed capability before it can create,
// route to, revoke, or destroy any task container.
type Server struct {
	verifier *runner.Verifier
	resolver TaskRunnerResolver
	http     *http.Client

	controlMu sync.Mutex
	controls  map[int64]*taskRunnerControl
}

type taskRunnerControl struct {
	active       int
	cancelResume context.CancelFunc
}

// 同一任务的暂停优先于尚未确认的恢复。保护范围覆盖 Docker 操作、Runner 确认和
// 失败后的重新冻结，避免旧请求的回滚覆盖新请求已经返回的成功结果。
func (s *Server) beginTaskControl(ctx context.Context, taskID int64, pausing bool) (context.Context, func()) {
	s.controlMu.Lock()
	defer s.controlMu.Unlock()
	current := s.controls[taskID]
	if current != nil && !pausing {
		return ctx, nil
	}
	if current == nil {
		if s.controls == nil {
			s.controls = make(map[int64]*taskRunnerControl)
		}
		current = &taskRunnerControl{}
		s.controls[taskID] = current
	}
	current.active++
	if !pausing {
		ctx, current.cancelResume = context.WithCancel(ctx)
	} else if current.cancelResume != nil {
		current.cancelResume()
	}
	return ctx, func() {
		s.controlMu.Lock()
		defer s.controlMu.Unlock()
		if !pausing {
			current.cancelResume()
			current.cancelResume = nil
		}
		current.active--
		if current.active == 0 {
			delete(s.controls, taskID)
		}
	}
}

// NewServer constructs a Supervisor handler from public trust material only.
func NewServer(publicKeyPath string, resolver TaskRunnerResolver) (*Server, error) {
	if resolver == nil {
		return nil, fmt.Errorf("sandbox task Runner resolver is required")
	}
	verifier, err := runner.LoadVerifier(publicKeyPath)
	if err != nil {
		return nil, err
	}
	return &Server{
		verifier: verifier,
		resolver: resolver,
		http: &http.Client{
			Timeout:   11 * time.Minute,
			Transport: &http.Transport{Proxy: nil},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return fmt.Errorf("sandbox Runner redirects are not allowed")
			},
		},
	}, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.URL.Path == "/health" {
		s.health(w, r)
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/metrics" {
		s.metrics(w, r)
		return
	}
	if r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	body, err := readRequestBody(r)
	if err != nil {
		http.Error(w, "invalid Runner request", http.StatusBadRequest)
		return
	}
	claim, err := s.verifyPathCapability(r.URL.Path, body)
	if err != nil {
		http.Error(w, "invalid Runner capability", http.StatusUnauthorized)
		return
	}
	switch r.URL.Path {
	case "/v1/commands", "/v1/files", "/v1/http", "/v1/probe":
		endpoint, err := s.ensureRunner(r.Context(), claim)
		if err != nil {
			// Preserve a generic response because this boundary faces the control plane,
			// while keeping deployment failures diagnosable on the Supervisor itself.
			log.Printf("[sandbox] task %d Runner unavailable: %v", claim.TaskID, err)
			http.Error(w, "task Runner is unavailable", http.StatusBadGateway)
			return
		}
		s.forward(w, r, endpoint, body)
	case "/v1/artifacts":
		endpoint, err := s.ensureRunner(r.Context(), claim)
		if err != nil {
			log.Printf("[sandbox] task %d Runner unavailable: %v", claim.TaskID, err)
			http.Error(w, "task Runner is unavailable", http.StatusBadGateway)
			return
		}
		s.forwardArtifact(w, r, endpoint, body)
	case "/v1/tasks/revoke":
		endpoint, found, err := s.resolver.Lookup(r.Context(), claim.TaskID)
		if err != nil {
			http.Error(w, "task Runner is unavailable", http.StatusBadGateway)
			return
		}
		if !found {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		s.forward(w, r, endpoint, body)
	case "/v1/tasks/pause", "/v1/tasks/resume":
		s.controlTaskRunner(w, r, claim, body)
	case "/v1/tasks/close":
		var request struct {
			Cause string `json:"cause"`
		}
		if err := json.Unmarshal(body, &request); err != nil {
			http.Error(w, "invalid Runner request", http.StatusBadRequest)
			return
		}
		cause, err := runner.NormalizeTaskDestructionCause(request.Cause)
		if err != nil {
			http.Error(w, "invalid task destruction cause", http.StatusBadRequest)
			return
		}
		if err := s.resolver.Stop(r.Context(), claim.TaskID, cause); err != nil {
			http.Error(w, "task Runner cleanup failed", http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case "/v1/tasks/profile":
		updater, ok := s.resolver.(taskRunnerProfileUpdater)
		if !ok || claim.Sandbox == nil {
			http.Error(w, "sandbox profile update is unavailable", http.StatusServiceUnavailable)
			return
		}
		applied, err := updater.UpdateSandboxProfile(r.Context(), claim.TaskID, *claim.Sandbox)
		if err != nil {
			log.Printf("[sandbox] task %d resource update failed: %v", claim.TaskID, err)
			http.Error(w, "sandbox profile update failed", http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]bool{"applied": applied}); err != nil {
			log.Printf("[sandbox] task %d profile update response failed: %v", claim.TaskID, err)
		}
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) ensureRunner(ctx context.Context, claim runner.Capability) (string, error) {
	if claim.Sandbox != nil {
		if resolver, ok := s.resolver.(taskRunnerProfileResolver); ok {
			return resolver.EnsureWithProfile(ctx, claim.TaskID, *claim.Sandbox)
		}
	}
	return s.resolver.Ensure(ctx, claim.TaskID)
}

func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	provider, ok := s.resolver.(TaskRunnerMetricsProvider)
	if !ok {
		http.NotFound(w, r)
		return
	}
	metrics, err := provider.SandboxMetrics(r.Context())
	if err != nil {
		http.Error(w, "sandbox metrics are unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(metrics)
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	ready := s.resolver.Ready(r.Context()) == nil
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(runner.HealthResponse{
		ProtocolVersion:        runner.ProtocolVersion,
		Ready:                  ready,
		NonRootRequired:        true,
		ReadOnlyRootRequired:   true,
		RootFilesystemReadOnly: true,
		WorkspaceReady:         ready,
		SandboxSupervisor:      true,
	})
}

func readRequestBody(r *http.Request) ([]byte, error) {
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, maxRunnerRequestBytes+1))
	if err != nil || len(body) > maxRunnerRequestBytes {
		return nil, fmt.Errorf("read request body")
	}
	return body, nil
}

func (s *Server) verifyPathCapability(path string, body []byte) (runner.Capability, error) {
	var envelope struct {
		Capability string `json:"capability"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil || strings.TrimSpace(envelope.Capability) == "" {
		return runner.Capability{}, fmt.Errorf("decode Runner capability")
	}
	claim, err := s.verifier.Verify(envelope.Capability)
	if err != nil {
		return runner.Capability{}, err
	}
	if !pathMatchesOperation(path, claim.Operation) {
		return runner.Capability{}, fmt.Errorf("Runner capability operation does not match route")
	}
	return claim, nil
}

func pathMatchesOperation(path, operation string) bool {
	switch path {
	case "/v1/commands":
		return operation == runner.OperationCommand
	case "/v1/files":
		return operation == runner.OperationFile
	case "/v1/artifacts":
		return operation == runner.OperationArtifact
	case "/v1/http":
		return operation == runner.OperationHTTP
	case "/v1/probe":
		return operation == runner.OperationProbe
	case "/v1/tasks/revoke":
		return operation == runner.OperationRevokeTask
	case "/v1/tasks/close":
		return operation == runner.OperationCloseTask
	case "/v1/tasks/pause":
		return operation == runner.OperationPauseTask
	case "/v1/tasks/resume":
		return operation == runner.OperationResumeTask
	case "/v1/tasks/profile":
		return operation == runner.OperationUpdateSandboxProfile
	default:
		return false
	}
}

func (s *Server) forwardArtifact(w http.ResponseWriter, original *http.Request, endpoint string, body []byte) {
	endpoint = strings.TrimRight(strings.TrimSpace(endpoint), "/")
	if endpoint == "" {
		http.Error(w, "task Runner is unavailable", http.StatusBadGateway)
		return
	}
	req, err := http.NewRequestWithContext(original.Context(), http.MethodPost, endpoint+original.URL.Path, bytes.NewReader(body))
	if err != nil {
		http.Error(w, "task Runner is unavailable", http.StatusBadGateway)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.http.Do(req)
	if err != nil {
		http.Error(w, "task Runner is unavailable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		responseBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if readErr != nil {
			log.Printf("[sandbox] Runner artifact error response read failed: %v", readErr)
			http.Error(w, "task Runner artifact request failed", http.StatusBadGateway)
			return
		}
		if contentType := resp.Header.Get("Content-Type"); contentType != "" {
			w.Header().Set("Content-Type", contentType)
		}
		w.WriteHeader(resp.StatusCode)
		if _, err := w.Write(responseBody); err != nil {
			log.Printf("[sandbox] Runner artifact error response forwarding failed: %v", err)
		}
		return
	}
	size := resp.ContentLength
	if size < 0 || size > runner.MaxArtifactBytes {
		http.Error(w, "task Runner artifact exceeds the Supervisor limit", http.StatusBadGateway)
		return
	}
	contentType := resp.Header.Get("Content-Type")
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", fmt.Sprintf("%d", size))
	if disposition := resp.Header.Get("Content-Disposition"); disposition != "" {
		w.Header().Set("Content-Disposition", disposition)
	}
	w.WriteHeader(http.StatusOK)
	if _, err := io.CopyN(w, resp.Body, size); err != nil {
		log.Printf("[sandbox] Runner artifact stream forwarding failed: %v", err)
	}
}

func (s *Server) controlTaskRunner(w http.ResponseWriter, r *http.Request, claim runner.Capability, body []byte) {
	controller, ok := s.resolver.(taskRunnerLifecycleController)
	if !ok {
		http.Error(w, "task Runner lifecycle control is unavailable", http.StatusServiceUnavailable)
		return
	}

	pausing := r.URL.Path == "/v1/tasks/pause"
	controlCtx, finish := s.beginTaskControl(r.Context(), claim.TaskID, pausing)
	if finish == nil {
		http.Error(w, "task Runner lifecycle change in progress", http.StatusConflict)
		return
	}
	defer finish()
	// 控制面请求的截止时间不会随 HTTP 传递，控制操作不能沿用长任务的转发超时。
	requestCtx, cancelRequest := context.WithTimeout(controlCtx, taskRunnerControlTimeout)
	defer cancelRequest()
	r = r.WithContext(requestCtx)
	// 已授权的冻结不能随控制面断线一起取消。恢复和业务转发仍使用原请求的上下文。
	freeze := func() bool {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), taskRunnerControlTimeout)
		defer cancel()
		if err := controller.Pause(ctx, claim.TaskID); err != nil {
			log.Printf("[sandbox] task %d freeze unconfirmed during %s", claim.TaskID, r.URL.Path)
			http.Error(w, "task Runner pause failed", http.StatusBadGateway)
			return false
		}
		return true
	}
	var initial taskRunnerContainerState
	guarded, guardedResume := controller.(taskRunnerConditionalResumer)
	if stateResolver, ok := s.resolver.(taskRunnerStateResolver); ok {
		ctx := r.Context()
		if pausing {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), taskRunnerControlTimeout)
			defer cancel()
		}
		state, err := stateResolver.TaskRunnerState(ctx, claim.TaskID)
		if err != nil || ctx.Err() != nil {
			// 首次状态读取可能暂时失败。冻结会重新核对容器归属，不能向未核实的地址转发。
			if pausing && !freeze() {
				return
			}
			http.Error(w, "task Runner is unavailable", http.StatusBadGateway)
			return
		}
		if !state.Exists || (pausing && (!state.Running || state.Paused)) {
			// 已冻结容器不能接收暂停请求，仍须确认网关已关闭旧连接。
			if guardedResume && pausing && state.Exists && state.Paused && !freeze() {
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if !pausing && !state.Running {
			http.Error(w, "task Runner container is not running", http.StatusConflict)
			return
		}
		initial = state
	}

	endpoint, found, err := s.resolver.Lookup(r.Context(), claim.TaskID)
	if err != nil || requestCtx.Err() != nil {
		if pausing && !freeze() {
			return
		}
		http.Error(w, "task Runner endpoint lookup failed", http.StatusBadGateway)
		return
	}
	if initial.Exists && !found {
		if pausing && !freeze() {
			return
		}
		http.Error(w, "task Runner endpoint is unavailable", http.StatusBadGateway)
		return
	}
	if !found {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if pausing {
		forwarded := httptest.NewRecorder()
		forwardStatus := s.forward(forwarded, r, endpoint, body)
		ackErr := requestCtx.Err()
		if !freeze() {
			return
		}
		if forwardStatus != http.StatusNoContent {
			writeTaskControlError(w, forwarded)
			return
		}
		if ackErr != nil {
			http.Error(w, "task Runner pause cancelled", http.StatusRequestTimeout)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if r.Context().Err() != nil {
		http.Error(w, "task Runner resume cancelled", http.StatusRequestTimeout)
		return
	}
	// 恢复路径取决于先前的冻结状态，不能用同一请求解冻后来才暂停的容器。
	var attempt taskRunnerResume
	if guardedResume && initial.Exists {
		attempt, err = guarded.resumeFromState(r.Context(), claim.TaskID, initial)
	} else {
		err = controller.Resume(r.Context(), claim.TaskID)
	}
	if err != nil {
		// Docker 可能已经完成解冻，只是后续状态核验失败。
		if freeze() {
			if errors.Is(err, errFrozenRunnerBusy) {
				log.Printf("[sandbox] task %d 恢复前仍有未退出的子进程，容器保持冻结", claim.TaskID)
				http.Error(w, "task Runner has residual processes", http.StatusConflict)
				return
			}
			http.Error(w, "task Runner resume failed", http.StatusBadGateway)
		}
		return
	}
	// Docker 解冻期间容器或地址可能已变化，不能把恢复请求交给另一实例。
	current, found, err := s.resolver.Lookup(r.Context(), claim.TaskID)
	if err != nil || !found || current != endpoint || requestCtx.Err() != nil {
		if freeze() {
			http.Error(w, "task Runner endpoint could not be confirmed after resume", http.StatusBadGateway)
		}
		return
	}
	forwarded := httptest.NewRecorder()
	resumeRequest := r
	if initial.Paused {
		// 暂停请求未必送达 Runner。只有 Supervisor 确认过冻结时才要求额外清理。
		resumeRequest = r.Clone(r.Context())
		resumeRequest.URL.Path = runner.ResumeFrozenTaskPath
	}
	status := s.forward(forwarded, resumeRequest, endpoint, body)
	if status != http.StatusNoContent || r.Context().Err() != nil {
		if !freeze() {
			return
		}
		if status == http.StatusNoContent {
			http.Error(w, "task Runner resume cancelled", http.StatusRequestTimeout)
			return
		}
		writeTaskControlError(w, forwarded)
		return
	}
	if guardedResume && initial.Exists {
		if err := guarded.confirmRunnerResume(r.Context(), claim.TaskID, attempt, endpoint); err != nil || requestCtx.Err() != nil {
			if freeze() {
				http.Error(w, "task Runner egress resume failed", http.StatusBadGateway)
			}
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func writeTaskControlError(w http.ResponseWriter, response *httptest.ResponseRecorder) {
	// 生命周期协议只接受 204。容器已重新冻结时，不能把意外的 2xx 透传为成功。
	if response.Code < http.StatusBadRequest || response.Code > 599 {
		http.Error(w, "unexpected task Runner lifecycle response", http.StatusBadGateway)
		return
	}
	for key, values := range response.Header() {
		w.Header()[key] = append([]string(nil), values...)
	}
	w.WriteHeader(response.Code)
	if _, err := w.Write(response.Body.Bytes()); err != nil {
		log.Printf("[sandbox] task lifecycle error response forwarding failed: %v", err)
	}
}

func (s *Server) forward(w http.ResponseWriter, original *http.Request, endpoint string, body []byte) int {
	endpoint = strings.TrimRight(strings.TrimSpace(endpoint), "/")
	if endpoint == "" {
		http.Error(w, "task Runner is unavailable", http.StatusBadGateway)
		return http.StatusBadGateway
	}
	req, err := http.NewRequestWithContext(original.Context(), http.MethodPost, endpoint+original.URL.Path, bytes.NewReader(body))
	if err != nil {
		http.Error(w, "task Runner is unavailable", http.StatusBadGateway)
		return http.StatusBadGateway
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.http.Do(req)
	if err != nil {
		http.Error(w, "task Runner is unavailable", http.StatusBadGateway)
		return http.StatusBadGateway
	}
	defer resp.Body.Close()
	if resp.ContentLength > maxRunnerResponseBytes {
		http.Error(w, "task Runner response exceeds the Supervisor limit", http.StatusBadGateway)
		return http.StatusBadGateway
	}
	responseBody, err := io.ReadAll(io.LimitReader(resp.Body, maxRunnerResponseBytes+1))
	if err != nil {
		log.Printf("[sandbox] Runner response read failed for %s: %v", original.URL.Path, err)
		http.Error(w, "task Runner response is unavailable", http.StatusBadGateway)
		return http.StatusBadGateway
	}
	if len(responseBody) > maxRunnerResponseBytes {
		http.Error(w, "task Runner response exceeds the Supervisor limit", http.StatusBadGateway)
		return http.StatusBadGateway
	}
	if contentType := resp.Header.Get("Content-Type"); contentType != "" {
		w.Header().Set("Content-Type", contentType)
	}
	w.WriteHeader(resp.StatusCode)
	if len(responseBody) == 0 {
		return resp.StatusCode
	}
	if _, err := w.Write(responseBody); err != nil {
		log.Printf("[sandbox] Runner response forwarding failed for %s: %v", original.URL.Path, err)
	}
	return resp.StatusCode
}
