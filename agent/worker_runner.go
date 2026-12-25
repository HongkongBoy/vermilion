package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/wpsec/ARTEX-local/runner"
)

// WorkerCommandRun is the minimum execution contract shared by the current
// host runner and a future disposable-container runner. It intentionally does
// not expose task stores, LLM credentials, JWT material, or arbitrary process
// environment to the command surface.
type WorkerCommandRun struct {
	TaskID                          int64
	IntentID                        int64
	WorkingDir                      string
	ArtifactDir                     string
	ProxyAddr                       string
	ProxyCACert                     string
	TargetHoneypotDetectionReporter TargetHoneypotHTTPDetectionReporter
	TargetHoneypotTCPProbe          *runner.ProbeResponse
}

// WorkerCommandRunner supplies process and scratch-file capabilities for one
// Worker run, so isolated tasks never borrow a control-plane filesystem path.
type WorkerCommandRunner interface {
	BashTool(WorkerCommandRun) actool.CoreTool
	FileTools(WorkerCommandRun) []actool.CoreTool
	BashEnv(WorkerCommandRun) []string
}

// dedicatedWorkerCommandRunner marks a runner that executes outside the control
// plane host. 蜜罐识别与规避任务绝不能静默回退到控制面的宿主执行。
type dedicatedWorkerCommandRunner interface {
	UsesDedicatedWorkerRunner() bool
}

// IsDedicatedWorkerCommandRunner reports whether the deployment supplied a
// command runner that is an execution boundary separate from the control plane.
func IsDedicatedWorkerCommandRunner(r WorkerCommandRunner) bool {
	dedicated, ok := r.(dedicatedWorkerCommandRunner)
	return ok && dedicated.UsesDedicatedWorkerRunner()
}

// TaskCommandRevoker lets the control plane invalidate a remote task boundary
// immediately after a critical 蜜罐识别与规避信号.
type TaskCommandRevoker interface {
	RevokeTask(context.Context, int64) error
}

type TaskCommandPauser interface {
	PauseTask(context.Context, int64) error
}

type TaskCommandResumer interface {
	ResumeTask(context.Context, int64) error
}

// TaskCommandCloser destroys the remote task scratch after a critical signal.
type TaskCommandCloser interface {
	CloseTask(context.Context, int64) error
}

// TaskCommandCloserWithCause keeps disposal diagnostics classified without
// exposing a generic metadata channel across the Runner boundary.
type TaskCommandCloserWithCause interface {
	CloseTaskWithCause(context.Context, int64, string) error
}

// TaskHTTPExecutor routes a rendered custom HTTP tool request through the
// task's Runner instead of letting the control plane originate target traffic.
type TaskHTTPExecutor interface {
	ExecuteHTTP(context.Context, WorkerCommandRun, runner.HTTPRequest) (runner.HTTPResponse, error)
}

type TaskTCPProbeExecutor interface {
	ExecuteTCPProbe(context.Context, WorkerCommandRun, runner.ProbeRequest) (runner.ProbeResponse, error)
}

type TaskTCPPortRangeScanner interface {
	ScanTCPPortRange(context.Context, WorkerCommandRun, string, int, int, []targetTCPPortScanEntry) (targetTCPPortRangeScanResult, error)
}

// DedicatedWorkerRunnerHealthChecker verifies that a dedicated Runner remains
// eligible for 蜜罐识别与规避任务 without exposing its control-plane state.
type DedicatedWorkerRunnerHealthChecker interface {
	CheckDedicatedRunner(context.Context) error
}

// ErrDedicatedRunnerNotReady marks a Supervisor that is still restoring its Docker dependencies.
var ErrDedicatedRunnerNotReady = errors.New("runner deployment is not ready")

// DedicatedWorkerRunnerMetrics is available only from the disposable-container
// Supervisor. It carries classified lifecycle data, never task payloads.
type DedicatedWorkerRunnerMetrics interface {
	SandboxMetrics(context.Context) (runner.SandboxMetrics, error)
}

// RunnerIntegritySignal contains only a fixed Runner self-integrity
// classification. It never carries command contents or environment values.
type RunnerIntegritySignal struct {
	TaskID    int64
	IntentID  int64
	EventType string
	Detail    string
}

// RunnerIntegritySignalReporter lets the control plane bind the one-way
// task-wide stop path without giving the Runner control-plane credentials.
type RunnerIntegritySignalReporter interface {
	SetRunnerIntegritySignalHandler(func(RunnerIntegritySignal))
}

// isolatedWorkerWorkspace marks runners whose command workspace is outside the
// control plane. It lets Worker keep default local file tools out of that path.
type isolatedWorkerWorkspace interface {
	UsesIsolatedWorkspace() bool
}

func runnerUsesIsolatedWorkspace(r WorkerCommandRunner) bool {
	isolated, ok := r.(isolatedWorkerWorkspace)
	return ok && isolated.UsesIsolatedWorkspace()
}

// DirectWorkerCommandRunner preserves the existing in-process Bash behavior.
// It is the compatibility default for tasks created without 蜜罐识别与规避策略.
type DirectWorkerCommandRunner struct{}

func (DirectWorkerCommandRunner) BashTool(WorkerCommandRun) actool.CoreTool    { return actool.NewBash() }
func (DirectWorkerCommandRunner) FileTools(WorkerCommandRun) []actool.CoreTool { return nil }
func (DirectWorkerCommandRunner) BashEnv(run WorkerCommandRun) []string {
	return proxyEnv(run.ProxyAddr, run.ProxyCACert)
}

// HardenedHostWorkerCommandRunner is an interim boundary used by 蜜罐识别与规避
// tasks before an operator deploys a disposable-container Runner. It removes
// inherited environment variables and exposes no background-task API, but it is
// still a host process and therefore must not be represented as full isolation.
type HardenedHostWorkerCommandRunner struct{}

func (HardenedHostWorkerCommandRunner) BashEnv(WorkerCommandRun) []string            { return nil }
func (HardenedHostWorkerCommandRunner) FileTools(WorkerCommandRun) []actool.CoreTool { return nil }

func (HardenedHostWorkerCommandRunner) BashTool(run WorkerCommandRun) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "Bash",
		Description: "在任务专属工作目录中执行前台 shell 命令。蜜罐识别与规避模式下命令使用最小环境，不继承控制面环境变量，也不提供后台任务 API。",
		Prompt:      "命令仅在当前任务工作目录中以前台方式执行。不要试图读取宿主环境、控制面凭据或绕过任务授权范围。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"command":    map[string]any{"type": "string", "description": "The shell command to execute."},
				"timeout_ms": map[string]any{"type": "integer", "description": "Timeout in ms (default 120000, max 600000)."},
			},
			"required": []any{"command"},
		},
		Permissions: func(_ context.Context, input json.RawMessage, _ permission.Context) permission.Decision {
			var request struct {
				Command string `json:"command"`
			}
			_ = json.Unmarshal(input, &request)
			return permission.AskUser("run shell command: " + request.Command)
		},
		Run: func(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			return runHardenedHostBash(ctx, input, tc, run)
		},
	})
}

// RemoteWorkerCommandRunner delegates Bash to a separately deployed Runner.
// The command request receives only a short-lived single-use capability signed
// by the control plane; no control-plane credential is sent to the Runner.
type RemoteWorkerCommandRunner struct {
	client         *runner.Client
	artifactMu     sync.Mutex
	tcpScanMu      sync.Mutex
	profileApplyMu sync.Mutex
	profileMu      sync.RWMutex
	profileFn      func() runner.SandboxProfile
	profiles       map[int64]runner.SandboxProfile

	integrityMu      sync.RWMutex
	integrityHandler func(RunnerIntegritySignal)
}

type SandboxProfileTaskApplyResult struct {
	TaskID int64  `json:"task_id"`
	Error  string `json:"error,omitempty"`
}

type SandboxProfileApplyResult struct {
	Revision       int64                           `json:"revision"`
	Applied        []int64                         `json:"applied_task_ids"`
	Pending        []int64                         `json:"pending_task_ids"`
	Failed         []SandboxProfileTaskApplyResult `json:"failed_tasks"`
	DiscoveryError string                          `json:"discovery_error,omitempty"`
}

func NewRemoteWorkerCommandRunner(client *runner.Client) (*RemoteWorkerCommandRunner, error) {
	if client == nil {
		return nil, fmt.Errorf("runner client is required")
	}
	return &RemoteWorkerCommandRunner{client: client}, nil
}

func (r *RemoteWorkerCommandRunner) SetSandboxProfileProvider(provider func() runner.SandboxProfile) {
	if r == nil {
		return
	}
	r.profileMu.Lock()
	r.profileFn = provider
	r.profileMu.Unlock()
}

func (r *RemoteWorkerCommandRunner) clientForRun(taskID int64) (*runner.Client, runner.SandboxProfile, error) {
	if r == nil || r.client == nil {
		return nil, runner.SandboxProfile{}, fmt.Errorf("runner client is unavailable")
	}
	r.profileApplyMu.Lock()
	defer r.profileApplyMu.Unlock()
	profile, err := r.currentSandboxProfile()
	if err != nil {
		return nil, runner.SandboxProfile{}, err
	}
	r.profileMu.Lock()
	if r.profiles == nil {
		r.profiles = make(map[int64]runner.SandboxProfile)
	}
	r.profiles[taskID] = profile
	r.profileMu.Unlock()
	client, err := r.client.WithSandboxProfile(profile)
	if err != nil {
		return nil, runner.SandboxProfile{}, err
	}
	return client, profile, nil
}

func (r *RemoteWorkerCommandRunner) currentSandboxProfile() (runner.SandboxProfile, error) {
	r.profileMu.RLock()
	provider := r.profileFn
	r.profileMu.RUnlock()
	profile := runner.DefaultSandboxProfile()
	if provider != nil {
		profile = provider()
	}
	if err := profile.Validate(); err != nil {
		return runner.SandboxProfile{}, err
	}
	return profile, nil
}

func (r *RemoteWorkerCommandRunner) PersistAndApplySandboxProfile(ctx context.Context, profile runner.SandboxProfile, persist func() error) (SandboxProfileApplyResult, error) {
	if r == nil || r.client == nil {
		return SandboxProfileApplyResult{}, fmt.Errorf("runner client is unavailable")
	}
	if persist == nil {
		return SandboxProfileApplyResult{}, fmt.Errorf("sandbox profile persistence is required")
	}
	if err := profile.Validate(); err != nil {
		return SandboxProfileApplyResult{}, err
	}
	r.profileApplyMu.Lock()
	defer r.profileApplyMu.Unlock()
	if err := persist(); err != nil {
		return SandboxProfileApplyResult{}, err
	}
	return r.applySandboxProfileLocked(ctx, profile), nil
}

func (r *RemoteWorkerCommandRunner) applySandboxProfileLocked(ctx context.Context, profile runner.SandboxProfile) SandboxProfileApplyResult {
	result := SandboxProfileApplyResult{Revision: profile.Revision, Applied: []int64{}, Pending: []int64{}, Failed: []SandboxProfileTaskApplyResult{}}
	taskSet := make(map[int64]struct{})
	r.profileMu.RLock()
	for taskID := range r.profiles {
		if taskID > 0 {
			taskSet[taskID] = struct{}{}
		}
	}
	r.profileMu.RUnlock()

	metrics, metricsErr := r.client.SandboxMetrics(ctx)
	if metricsErr != nil {
		log.Printf("[sandbox-settings] 读取现存 Runner 清单失败，无法确认全部存活沙箱的即时更新: %v", metricsErr)
		result.DiscoveryError = "无法读取现存 Runner 清单，未能确认全部存活沙箱已即时更新。"
	} else {
		for _, task := range metrics.Tasks {
			if task.TaskID <= 0 {
				continue
			}
			if task.DestroyedAt != nil {
				delete(taskSet, task.TaskID)
				continue
			}
			taskSet[task.TaskID] = struct{}{}
		}
	}
	taskIDs := make([]int64, 0, len(taskSet))
	for taskID := range taskSet {
		taskIDs = append(taskIDs, taskID)
	}
	sort.Slice(taskIDs, func(i, j int) bool { return taskIDs[i] < taskIDs[j] })
	for _, taskID := range taskIDs {
		client, err := r.client.WithSandboxProfile(profile)
		applied := false
		if err == nil {
			applied, err = client.ApplySandboxProfile(ctx, taskID, profile)
		}
		if err != nil {
			result.Failed = append(result.Failed, SandboxProfileTaskApplyResult{TaskID: taskID, Error: err.Error()})
			continue
		}
		r.profileMu.Lock()
		if current, exists := r.profiles[taskID]; exists && current.Revision <= profile.Revision {
			r.profiles[taskID] = profile
		}
		r.profileMu.Unlock()
		if applied {
			result.Applied = append(result.Applied, taskID)
		} else {
			result.Pending = append(result.Pending, taskID)
		}
	}
	return result
}

func (r *RemoteWorkerCommandRunner) BashEnv(WorkerCommandRun) []string { return nil }

func (r *RemoteWorkerCommandRunner) RevokeTask(ctx context.Context, taskID int64) error {
	return r.client.RevokeTask(ctx, taskID)
}

func (r *RemoteWorkerCommandRunner) PauseTask(ctx context.Context, taskID int64) error {
	if r == nil || r.client == nil {
		return fmt.Errorf("runner client is unavailable")
	}
	r.profileApplyMu.Lock()
	defer r.profileApplyMu.Unlock()
	return r.client.PauseTask(ctx, taskID)
}

func (r *RemoteWorkerCommandRunner) ResumeTask(ctx context.Context, taskID int64) error {
	if r == nil || r.client == nil {
		return fmt.Errorf("runner client is unavailable")
	}
	r.profileApplyMu.Lock()
	defer r.profileApplyMu.Unlock()
	return r.client.ResumeTask(ctx, taskID)
}

func (r *RemoteWorkerCommandRunner) CloseTask(ctx context.Context, taskID int64) error {
	r.profileApplyMu.Lock()
	defer r.profileApplyMu.Unlock()
	err := r.client.CloseTask(ctx, taskID)
	if err == nil {
		r.clearSandboxProfile(taskID)
	}
	return err
}

func (r *RemoteWorkerCommandRunner) CloseTaskWithCause(ctx context.Context, taskID int64, cause string) error {
	r.profileApplyMu.Lock()
	defer r.profileApplyMu.Unlock()
	err := r.client.CloseTaskWithCause(ctx, taskID, cause)
	if err == nil {
		r.clearSandboxProfile(taskID)
	}
	return err
}

func (r *RemoteWorkerCommandRunner) clearSandboxProfile(taskID int64) {
	if r == nil {
		return
	}
	r.profileMu.Lock()
	delete(r.profiles, taskID)
	r.profileMu.Unlock()
}

func (r *RemoteWorkerCommandRunner) ExecuteHTTP(ctx context.Context, run WorkerCommandRun, request runner.HTTPRequest) (runner.HTTPResponse, error) {
	client, _, err := r.clientForRun(run.TaskID)
	if err != nil {
		return runner.HTTPResponse{}, err
	}
	captureRequested := request.CaptureHoneypotEvidence
	if run.TargetHoneypotDetectionReporter != nil {
		request.CaptureHoneypotEvidence = true
	}
	response, err := client.HTTP(ctx, run.TaskID, run.IntentID, request)
	if err != nil {
		return runner.HTTPResponse{}, err
	}
	if response.IntegrityEvent != nil {
		r.reportIntegrity(run, response.IntegrityEvent)
		return runner.HTTPResponse{
			IsError: true, Error: "runner integrity check failed", IntegrityEvent: response.IntegrityEvent,
		}, nil
	}
	signals := response.HoneypotSignals
	if len(signals) == 0 && response.HoneypotSignal != nil {
		signals = []runner.HoneypotSignal{*response.HoneypotSignal}
	}
	if len(signals) > 1 {
		selected := signals[0]
		for _, signal := range signals {
			if signal.Confidence == "high" {
				selected = signal
				break
			}
		}
		signals = []runner.HoneypotSignal{selected}
	}
	if len(signals) == 0 && run.TargetHoneypotDetectionReporter != nil {
		signals = []runner.HoneypotSignal{{Signal: "service_observation", Confidence: "low"}}
	}
	for _, signal := range signals {
		if run.TargetHoneypotDetectionReporter == nil {
			break
		}
		var evidence runner.HoneypotEvidence
		if response.HoneypotEvidence != nil {
			evidence = *response.HoneypotEvidence
		} else {
			evidence.Status = response.Status
			evidence.Body = []byte(response.Body)
		}
		requestHeaders := make(map[string]string, len(request.Headers))
		for name, value := range request.Headers {
			if strings.EqualFold(strings.TrimSpace(name), runner.EgressCapabilityHeader) {
				continue
			}
			requestHeaders[name] = value
		}
		outcome, reportErr := run.TargetHoneypotDetectionReporter(TargetHoneypotHTTPDetection{
			TaskID: run.TaskID, IntentID: run.IntentID, TargetURL: request.URL,
			RequestMethod: request.Method, RequestHeaders: requestHeaders, RequestBody: request.Body,
			ResponseStatus: evidence.Status, ResponseHeaders: evidence.Headers, ResponseBody: evidence.Body,
			ResponseBodyTruncated: evidence.BodyTruncated,
			HTTPProbeAttempted:    true, HTTPProbeFailed: response.IsError,
			HTTPAllowInvalidTLSCert: request.AllowInvalidTLSCert && !response.IsError,
			TCPProbe:                cloneTargetHoneypotProbeResponse(run.TargetHoneypotTCPProbe),
			Signal:                  signal.Signal, Confidence: signal.Confidence,
		})
		if reportErr != nil {
			log.Printf("[target-honeypot] 上报 Runner HTTP 检测结果失败: %v", reportErr)
			return runner.HTTPResponse{}, fmt.Errorf("上报 Runner HTTP 蜜罐检测结果失败")
		}
		if outcome.Status == "avoided" || outcome.Status == "isolated" {
			response.HoneypotAvoided = true
		}
	}
	if run.TargetHoneypotDetectionReporter != nil || !captureRequested {
		response.HoneypotEvidence = nil
	}
	return response, nil
}

func cloneTargetHoneypotProbeResponse(response *runner.ProbeResponse) *runner.ProbeResponse {
	if response == nil {
		return nil
	}
	cloned := *response
	cloned.Data = append([]byte(nil), response.Data...)
	if response.Timing != nil {
		timing := *response.Timing
		if response.Timing.FirstDataReadAfterTunnelMS != nil {
			value := *response.Timing.FirstDataReadAfterTunnelMS
			timing.FirstDataReadAfterTunnelMS = &value
		}
		if response.Timing.FirstDataReadAfterFirstWriteMS != nil {
			value := *response.Timing.FirstDataReadAfterFirstWriteMS
			timing.FirstDataReadAfterFirstWriteMS = &value
		}
		cloned.Timing = &timing
	}
	if response.TLS != nil {
		tlsInfo := *response.TLS
		tlsInfo.DNSNames = append([]string(nil), response.TLS.DNSNames...)
		cloned.TLS = &tlsInfo
	}
	return &cloned
}

func (r *RemoteWorkerCommandRunner) ExecuteTCPProbe(ctx context.Context, run WorkerCommandRun, request runner.ProbeRequest) (runner.ProbeResponse, error) {
	client, _, err := r.clientForRun(run.TaskID)
	if err != nil {
		return runner.ProbeResponse{}, err
	}
	response, err := client.TCPProbe(ctx, run.TaskID, run.IntentID, request)
	if err != nil {
		return runner.ProbeResponse{}, err
	}
	if response.IntegrityEvent != nil {
		r.reportIntegrity(run, response.IntegrityEvent)
		return runner.ProbeResponse{}, fmt.Errorf("runner integrity check failed")
	}
	return response, nil
}

func (r *RemoteWorkerCommandRunner) CheckDedicatedRunner(ctx context.Context) error {
	if r == nil || r.client == nil {
		return fmt.Errorf("runner client is unavailable")
	}
	health, err := r.client.Health(ctx)
	if err != nil {
		return err
	}
	if health.ProtocolVersion != runner.ProtocolVersion {
		return fmt.Errorf("runner 能力协议版本不匹配: got=%d want=%d", health.ProtocolVersion, runner.ProtocolVersion)
	}
	if !health.SandboxSupervisor {
		return fmt.Errorf("runner endpoint is not a Sandbox Supervisor")
	}
	if !health.NonRootRequired || !health.ReadOnlyRootRequired || !health.RootFilesystemReadOnly {
		return fmt.Errorf("runner deployment does not satisfy isolation requirements")
	}
	if !health.Ready {
		return ErrDedicatedRunnerNotReady
	}
	if !health.WorkspaceReady {
		return fmt.Errorf("runner workspace is not ready")
	}
	return nil
}

func (r *RemoteWorkerCommandRunner) SandboxMetrics(ctx context.Context) (runner.SandboxMetrics, error) {
	if r == nil || r.client == nil {
		return runner.SandboxMetrics{}, fmt.Errorf("runner client is unavailable")
	}
	return r.client.SandboxMetrics(ctx)
}

func (r *RemoteWorkerCommandRunner) SetRunnerIntegritySignalHandler(handler func(RunnerIntegritySignal)) {
	r.integrityMu.Lock()
	r.integrityHandler = handler
	r.integrityMu.Unlock()
}

func (r *RemoteWorkerCommandRunner) reportIntegrity(run WorkerCommandRun, event *runner.IntegrityEvent) {
	if event == nil {
		return
	}
	r.integrityMu.RLock()
	handler := r.integrityHandler
	r.integrityMu.RUnlock()
	if handler != nil {
		handler(RunnerIntegritySignal{TaskID: run.TaskID, IntentID: run.IntentID, EventType: event.Type, Detail: event.Detail})
	}
}

func (*RemoteWorkerCommandRunner) UsesIsolatedWorkspace() bool { return true }

func (*RemoteWorkerCommandRunner) UsesDedicatedWorkerRunner() bool { return true }

func (r *RemoteWorkerCommandRunner) BashTool(run WorkerCommandRun) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "Bash",
		Description: "通过隔离 Worker Runner 在任务专属 scratch 中执行前台 shell 命令。Runner 不持有控制面数据库、LLM、JWT 或环境凭据，也不提供后台任务 API。",
		Prompt:      "命令在隔离 Runner 的当前任务 scratch 中执行。只执行授权范围内的动作；不要尝试访问控制面或绕过 Runner 边界。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"command":    map[string]any{"type": "string", "description": "The shell command to execute."},
				"timeout_ms": map[string]any{"type": "integer", "description": "Timeout in ms (default 120000, max 600000)."},
			},
			"required": []any{"command"},
		},
		Permissions: func(_ context.Context, input json.RawMessage, _ permission.Context) permission.Decision {
			var request struct {
				Command string `json:"command"`
			}
			_ = json.Unmarshal(input, &request)
			return permission.AskUser("run shell command: " + request.Command)
		},
		Run: func(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			return runRemoteBash(ctx, input, tc, r, run)
		},
	})
}

// FileTools restores Read/Write/Edit/LS in remote mode. The names remain
// compatible with the standard tools, but every operation is signed and served
// from the Runner's task/intent scratch rather than the control-plane workdir.
func (r *RemoteWorkerCommandRunner) FileTools(run WorkerCommandRun) []actool.CoreTool {
	tools := []actool.CoreTool{
		r.remoteFileTool(run, "Read", runnerFileRead),
		r.remoteFileTool(run, "Write", runnerFileWrite),
		r.remoteFileTool(run, "Edit", runnerFileEdit),
		r.remoteFileTool(run, "LS", runnerFileList),
	}
	if run.ArtifactDir != "" {
		tools = append(tools, r.artifactTool(run))
	}
	return tools
}

const (
	runnerFileRead  = "read"
	runnerFileWrite = "write"
	runnerFileEdit  = "edit"
	runnerFileList  = "list"
)

func (r *RemoteWorkerCommandRunner) remoteFileTool(run WorkerCommandRun, name, operation string) actool.CoreTool {
	readOnly := operation == runnerFileRead || operation == runnerFileList
	description, prompt, schema := remoteFileSpec(operation)
	return actool.Build(actool.Spec{
		Name:        name,
		Description: description,
		Prompt:      prompt,
		Schema:      schema,
		ReadOnly: func(json.RawMessage) bool {
			return readOnly
		},
		Concurrent: func(json.RawMessage) bool {
			return readOnly
		},
		Permissions: func(_ context.Context, _ json.RawMessage, _ permission.Context) permission.Decision {
			if readOnly {
				return permission.Allowed()
			}
			return permission.AskUser("modify an isolated Runner scratch file")
		},
		Run: func(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			return r.runRemoteFile(ctx, input, tc, run, operation)
		},
	})
}

func remoteFileSpec(operation string) (string, string, map[string]any) {
	switch operation {
	case runnerFileRead:
		return "Reads a file from the isolated Runner scratch and returns its contents with line numbers. Use offset/limit for large files.",
			"file_path must be relative to the current isolated Runner scratch. Output lines are prefixed with their 1-based line number.", map[string]any{
				"type": "object", "properties": map[string]any{
					"file_path": map[string]any{"type": "string", "description": "Scratch-relative path to the file to read."},
					"offset":    map[string]any{"type": "integer", "description": "1-based line to start from."},
					"limit":     map[string]any{"type": "integer", "description": "Max lines to read (default 2000)."},
				}, "required": []any{"file_path"},
			}
	case runnerFileWrite:
		return "Writes a file in the isolated Runner scratch, creating parent directories and overwriting an existing file.",
			"file_path must be relative to the current isolated Runner scratch. Provide complete contents; Write replaces the whole file.", map[string]any{
				"type": "object", "properties": map[string]any{
					"file_path": map[string]any{"type": "string", "description": "Scratch-relative path of the file to write."},
					"content":   map[string]any{"type": "string", "description": "Full contents to write."},
				}, "required": []any{"file_path", "content"},
			}
	case runnerFileEdit:
		return "Performs an exact string replacement in an isolated Runner scratch file. Read the file first so old_string matches precisely.",
			"file_path must be relative to the current isolated Runner scratch. old_string must match exactly once unless replace_all is true.", map[string]any{
				"type": "object", "properties": map[string]any{
					"file_path":   map[string]any{"type": "string", "description": "Scratch-relative path of the file to edit."},
					"old_string":  map[string]any{"type": "string", "description": "Exact text to replace."},
					"new_string":  map[string]any{"type": "string", "description": "Replacement text."},
					"replace_all": map[string]any{"type": "boolean", "description": "Replace all occurrences."},
				}, "required": []any{"file_path", "old_string", "new_string"},
			}
	default:
		return "Lists the files and subdirectories of the current isolated Runner scratch.",
			"path must be relative to the current isolated Runner scratch and defaults to that scratch.", map[string]any{
				"type": "object", "properties": map[string]any{
					"path": map[string]any{"type": "string", "description": "Scratch-relative directory to list (default current scratch)."},
				},
			}
	}
}

func (r *RemoteWorkerCommandRunner) runRemoteFile(ctx context.Context, input json.RawMessage, tc *actool.ToolContext, run WorkerCommandRun, operation string) (actool.Result, error) {
	var in struct {
		FilePath   string `json:"file_path"`
		Path       string `json:"path"`
		Content    string `json:"content"`
		OldString  string `json:"old_string"`
		NewString  string `json:"new_string"`
		ReplaceAll bool   `json:"replace_all"`
		Offset     int    `json:"offset"`
		Limit      int    `json:"limit"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Result{}, err
	}
	path := in.FilePath
	if operation == runnerFileList {
		path = in.Path
	}
	client, _, err := r.clientForRun(run.TaskID)
	if err != nil {
		return actool.Errorf("Error: isolated Runner rejected this scratch file operation"), nil
	}
	response, err := client.File(ctx, run.TaskID, run.IntentID, runner.FileRequest{
		Operation: operation, Path: path, Content: in.Content, OldString: in.OldString, NewString: in.NewString,
		ReplaceAll: in.ReplaceAll, Offset: in.Offset, Limit: in.Limit,
	})
	if err != nil {
		return actool.Errorf("Error: isolated Runner rejected this scratch file operation"), nil
	}
	if response.IntegrityEvent != nil {
		r.reportIntegrity(run, response.IntegrityEvent)
		return actool.Errorf("Error: isolated Runner reported an environment integrity anomaly; the task has been paused"), nil
	}
	out := actool.Capture(tc, response.Output)
	if response.IsError {
		return actool.Errorf(out), nil
	}
	if strings.TrimSpace(out) == "" {
		out = "(scratch file operation produced no output)"
	}
	return actool.Text(out), nil
}

func runRemoteBash(ctx context.Context, input json.RawMessage, tc *actool.ToolContext, remote *RemoteWorkerCommandRunner, run WorkerCommandRun) (actool.Result, error) {
	var request struct {
		Command   string `json:"command"`
		TimeoutMS int    `json:"timeout_ms"`
	}
	if err := json.Unmarshal(input, &request); err != nil {
		return actool.Result{}, err
	}
	if strings.TrimSpace(request.Command) == "" {
		return actool.Errorf("Error: command is required"), nil
	}
	client, _, err := remote.clientForRun(run.TaskID)
	if err != nil {
		return actool.Errorf("Error: isolated Runner is unavailable or rejected this command"), nil
	}
	response, err := client.Execute(ctx, run.TaskID, run.IntentID, request.Command, request.TimeoutMS)
	if err != nil {
		return actool.Errorf("Error: isolated Runner is unavailable or rejected this command"), nil
	}
	if response.IntegrityEvent != nil {
		remote.reportIntegrity(run, response.IntegrityEvent)
		return actool.Errorf("Error: isolated Runner reported an environment integrity anomaly; the task has been paused"), nil
	}
	out := actool.Capture(tc, response.Output)
	if response.Truncated {
		out += "\n\n[runner output truncated]"
	}
	if response.TimedOut {
		return actool.Errorf(out + "\n\n[command timed out in isolated Runner]"), nil
	}
	if response.ExitCode != 0 {
		if strings.TrimSpace(out) == "" {
			out = "(no output)"
		}
		return actool.Errorf(fmt.Sprintf("%s\n\n[exit code %d]", out, response.ExitCode)), nil
	}
	if strings.TrimSpace(out) == "" {
		out = "(command produced no output)"
	}
	return actool.Text(out), nil
}

func hardenedHostEnv(run WorkerCommandRun, tempDir string) []string {
	// Do not derive this from os.Environ: the parent process may hold database,
	// LLM, JWT, registry, or deployment credentials unrelated to a Worker task.
	env := []string{
		"HOME=" + run.WorkingDir,
		"TMPDIR=" + tempDir,
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"LANG=C.UTF-8",
		"LC_ALL=C.UTF-8",
	}
	return append(env, proxyEnv(run.ProxyAddr, run.ProxyCACert)...)
}

func runHardenedHostBash(ctx context.Context, input json.RawMessage, tc *actool.ToolContext, run WorkerCommandRun) (actool.Result, error) {
	var request struct {
		Command   string `json:"command"`
		TimeoutMS int    `json:"timeout_ms"`
	}
	if err := json.Unmarshal(input, &request); err != nil {
		return actool.Result{}, err
	}
	if strings.TrimSpace(request.Command) == "" {
		return actool.Errorf("Error: command is required"), nil
	}
	timeout := 120 * time.Second
	if request.TimeoutMS > 0 {
		timeout = time.Duration(request.TimeoutMS) * time.Millisecond
		if timeout > 600*time.Second {
			timeout = 600 * time.Second
		}
	}
	tempDir := filepath.Join(run.WorkingDir, ".runner-tmp")
	if err := os.MkdirAll(tempDir, 0o700); err != nil {
		return actool.Errorf("Error: create worker temp directory: " + err.Error()), nil
	}

	commandCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.Command("/bin/sh", "-c", request.Command)
	cmd.Dir = run.WorkingDir
	cmd.Env = hardenedHostEnv(run, tempDir)
	prepareWorkerCommandGroup(cmd)
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		return actool.Errorf("Error: start worker command: " + err.Error()), nil
	}
	wait := make(chan error, 1)
	go func() { wait <- cmd.Wait() }()
	var err error
	select {
	case err = <-wait:
	case <-commandCtx.Done():
		stopWorkerCommandGroup(cmd)
		err = <-wait
	}
	out := actool.Capture(tc, output.String())
	if commandCtx.Err() == context.DeadlineExceeded {
		return actool.Errorf(out + fmt.Sprintf("\n\n[command timed out after %s]", timeout)), nil
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			if strings.TrimSpace(out) == "" {
				out = "(no output)"
			}
			return actool.Errorf(fmt.Sprintf("%s\n\n[exit code %d]", out, exitErr.ExitCode())), nil
		}
		return actool.Errorf(fmt.Sprintf("%s\n\n[failed to run: %v]", out, err)), nil
	}
	if strings.TrimSpace(out) == "" {
		out = "(command produced no output)"
	}
	return actool.Text(out), nil
}
