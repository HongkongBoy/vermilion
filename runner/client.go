package runner

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client is the control-plane side of the narrow Runner protocol.
type Client struct {
	endpoint string
	signer   *Signer
	http     *http.Client
}

type clientRevokeRequest struct {
	Capability string `json:"capability"`
	Cause      string `json:"cause,omitempty"`
}

func NewClient(endpoint string, signer *Signer) (*Client, error) {
	return NewClientWithTLS(endpoint, signer, nil)
}

// WithSandboxProfile returns a client clone whose signed capabilities carry the
// current operator-approved settings for one task Runner.
func (c *Client) WithSandboxProfile(profile SandboxProfile) (*Client, error) {
	if c == nil || c.signer == nil {
		return nil, fmt.Errorf("runner client is unavailable")
	}
	if err := profile.Validate(); err != nil {
		return nil, err
	}
	signer := *c.signer
	profileCopy := profile
	signer.sandbox = &profileCopy
	client := *c
	client.signer = &signer
	return &client, nil
}

// ApplySandboxProfile updates the Docker-owned limits for one already active task.
func (c *Client) ApplySandboxProfile(ctx context.Context, taskID int64, profile SandboxProfile) (bool, error) {
	if c == nil || c.signer == nil {
		return false, fmt.Errorf("runner client is unavailable")
	}
	capability, err := c.signer.IssueSandboxProfile(taskID, profile, 30*time.Second)
	if err != nil {
		return false, err
	}
	body, err := json.Marshal(clientRevokeRequest{Capability: capability})
	if err != nil {
		return false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+"/v1/tasks/profile", bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return false, fmt.Errorf("runner sandbox profile update: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return false, fmt.Errorf("runner rejected sandbox profile update: status %d", resp.StatusCode)
	}
	var result struct {
		Applied bool `json:"applied"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&result); err != nil {
		return false, fmt.Errorf("decode sandbox profile update response: %w", err)
	}
	return result.Applied, nil
}

// NewClientWithTLS creates a Runner client without inheriting process proxy
// settings. tlsConfig is deployment-owned and may carry a private CA and mTLS
// certificate for a non-loopback Supervisor endpoint.
func NewClientWithTLS(endpoint string, signer *Signer, tlsConfig *tls.Config) (*Client, error) {
	endpoint = strings.TrimRight(strings.TrimSpace(endpoint), "/")
	if endpoint == "" || signer == nil {
		return nil, fmt.Errorf("runner endpoint and signer are required")
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("invalid runner endpoint")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("runner endpoint must use HTTP or HTTPS")
	}
	if u.Scheme == "http" && !isLoopbackIP(u.Hostname()) {
		return nil, fmt.Errorf("non-loopback runner endpoint must use HTTPS")
	}
	baseTransport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, fmt.Errorf("default HTTP transport is unavailable")
	}
	transport := baseTransport.Clone()
	transport.Proxy = nil
	if tlsConfig != nil {
		transport.TLSClientConfig = tlsConfig.Clone()
	}
	return &Client{
		endpoint: endpoint,
		signer:   signer,
		http: &http.Client{
			Timeout:   11 * time.Minute,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return fmt.Errorf("runner redirects are not allowed")
			},
		},
	}, nil
}

// isLoopbackIP deliberately accepts only literal loopback addresses. A hostname
// can be remapped outside the host, which would turn an apparently local HTTP
// endpoint into an unprotected network connection.
func isLoopbackIP(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Health reads the Runner's compact deployment readiness signal. Callers must
// provide a short deadline because this is used as an enable/create preflight.
func (c *Client) Health(ctx context.Context) (HealthResponse, error) {
	if c == nil || c.http == nil {
		return HealthResponse{}, fmt.Errorf("runner client is unavailable")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint+"/health", nil)
	if err != nil {
		return HealthResponse{}, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return HealthResponse{}, fmt.Errorf("runner health request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return HealthResponse{}, fmt.Errorf("runner health check: status %d", resp.StatusCode)
	}
	var health HealthResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&health); err != nil {
		return HealthResponse{}, fmt.Errorf("decode runner health response: %w", err)
	}
	return health, nil
}

// SandboxMetrics reads classified lifecycle metrics from a protected Sandbox
// Supervisor. The endpoint contains no capability, command, target or secret.
func (c *Client) SandboxMetrics(ctx context.Context) (SandboxMetrics, error) {
	if c == nil || c.http == nil {
		return SandboxMetrics{}, fmt.Errorf("runner client is unavailable")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint+"/metrics", nil)
	if err != nil {
		return SandboxMetrics{}, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return SandboxMetrics{}, fmt.Errorf("read Sandbox metrics: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return SandboxMetrics{}, fmt.Errorf("read Sandbox metrics: status %d", resp.StatusCode)
	}
	var metrics SandboxMetrics
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&metrics); err != nil {
		return SandboxMetrics{}, fmt.Errorf("decode Sandbox metrics: %w", err)
	}
	return metrics, nil
}

// File executes one scratch-scoped file operation with a single-use capability.
func (c *Client) File(ctx context.Context, taskID, intentID int64, request FileRequest) (FileResponse, error) {
	if c == nil || c.signer == nil {
		return FileResponse{}, fmt.Errorf("runner client is unavailable")
	}
	capability, err := c.signer.IssueFile(taskID, intentID, request, 2*time.Minute)
	if err != nil {
		return FileResponse{}, err
	}
	request.Capability = capability
	body, err := json.Marshal(request)
	if err != nil {
		return FileResponse{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+"/v1/files", bytes.NewReader(body))
	if err != nil {
		return FileResponse{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return FileResponse{}, fmt.Errorf("runner file request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return FileResponse{}, fmt.Errorf("runner rejected file operation: status %d", resp.StatusCode)
	}
	var result FileResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxCommandOutput+4096)).Decode(&result); err != nil {
		return FileResponse{}, fmt.Errorf("decode runner file response: %w", err)
	}
	return result, nil
}

// AppendScratchFile appends one bounded chunk with an expected offset so a
// retried request cannot duplicate evidence already written to task scratch.
func (c *Client) AppendScratchFile(ctx context.Context, taskID, intentID int64, path string, expectedSize int64, content string) (FileResponse, error) {
	return c.File(ctx, taskID, intentID, FileRequest{
		Operation: fileOperationAppend, Path: path, ExpectedSize: expectedSize, Content: content,
	})
}

// ArtifactStream is a bounded binary file stream from one task's Runner scratch.
type ArtifactStream struct {
	Body io.ReadCloser
	Size int64
}

func (s *ArtifactStream) Close() error {
	if s == nil || s.Body == nil {
		return nil
	}
	return s.Body.Close()
}

// OpenArtifact streams one signed scratch file without materializing its contents
// in memory or returning them as a model/tool response.
func (c *Client) OpenArtifact(ctx context.Context, taskID, intentID int64, path string) (*ArtifactStream, error) {
	if c == nil || c.signer == nil {
		return nil, fmt.Errorf("runner client is unavailable")
	}
	request := ArtifactRequest{Path: path}
	capability, err := c.signer.IssueArtifact(taskID, intentID, request, 2*time.Minute)
	if err != nil {
		return nil, err
	}
	request.Capability = capability
	body, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+"/v1/artifacts", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("runner artifact request: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		errorBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 4096))
		closeErr := resp.Body.Close()
		if readErr != nil || closeErr != nil {
			return nil, fmt.Errorf("read Runner artifact error response: %w", errors.Join(readErr, closeErr))
		}
		var response FileResponse
		if json.Unmarshal(errorBody, &response) == nil && response.IntegrityEvent != nil {
			return nil, &ArtifactError{IntegrityEvent: response.IntegrityEvent}
		}
		return nil, fmt.Errorf("Runner rejected artifact request: status %d", resp.StatusCode)
	}
	if resp.ContentLength < 0 || resp.ContentLength > MaxArtifactBytes {
		if err := resp.Body.Close(); err != nil {
			return nil, errors.Join(fmt.Errorf("Runner artifact transfer limit exceeded"), err)
		}
		return nil, fmt.Errorf("Runner artifact transfer limit exceeded")
	}
	return &ArtifactStream{Body: resp.Body, Size: resp.ContentLength}, nil
}

// HTTP executes one custom HTTP request from the task Runner using a single-use
// capability. The control plane signs the rendered request but never sends it.
func (c *Client) HTTP(ctx context.Context, taskID, intentID int64, request HTTPRequest) (HTTPResponse, error) {
	if c == nil || c.signer == nil {
		return HTTPResponse{}, fmt.Errorf("runner client is unavailable")
	}
	lifetime := 90 * time.Second
	if request.TimeoutMS > 0 {
		lifetime = time.Duration(request.TimeoutMS)*time.Millisecond + 30*time.Second
	}
	if intentID > 0 && strings.TrimSpace(request.Proxy) == "" {
		egressRequest, err := EgressRequestForURL(request.URL)
		if err != nil {
			return HTTPResponse{}, err
		}
		egressCapability, err := c.signer.IssueEgress(taskID, intentID, egressRequest, lifetime)
		if err != nil {
			return HTTPResponse{}, err
		}
		request.EgressCapability = egressCapability
	}
	capability, err := c.signer.IssueHTTP(taskID, intentID, request, lifetime)
	if err != nil {
		return HTTPResponse{}, err
	}
	request.Capability = capability
	body, err := json.Marshal(request)
	if err != nil {
		return HTTPResponse{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+"/v1/http", bytes.NewReader(body))
	if err != nil {
		return HTTPResponse{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return HTTPResponse{}, fmt.Errorf("runner HTTP request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return HTTPResponse{}, fmt.Errorf("runner rejected HTTP operation: status %d", resp.StatusCode)
	}
	var result HTTPResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxRunnerHTTPResponsePayload)).Decode(&result); err != nil {
		return HTTPResponse{}, fmt.Errorf("decode runner HTTP response: %w", err)
	}
	return result, nil
}

// TCPProbe observes one exact task-authorized service through the Sandbox egress tunnel.
func (c *Client) TCPProbe(ctx context.Context, taskID, intentID int64, request ProbeRequest) (ProbeResponse, error) {
	if c == nil || c.signer == nil {
		return ProbeResponse{}, fmt.Errorf("runner client is unavailable")
	}
	if intentID <= 0 {
		return ProbeResponse{}, fmt.Errorf("task and intent ids must be positive")
	}
	lifetime := 15 * time.Second
	if request.TimeoutMS > 0 {
		lifetime = time.Duration(request.TimeoutMS)*time.Millisecond + 10*time.Second
	}
	egress, err := NewEgressRequest(request.Host, request.Port, "https")
	if err != nil {
		return ProbeResponse{}, err
	}
	request.EgressCapability, err = c.signer.IssueEgress(taskID, intentID, egress, lifetime)
	if err != nil {
		return ProbeResponse{}, err
	}
	request.Capability, err = c.signer.IssueProbe(taskID, intentID, request, lifetime)
	if err != nil {
		return ProbeResponse{}, err
	}
	body, err := json.Marshal(request)
	if err != nil {
		return ProbeResponse{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+"/v1/probe", bytes.NewReader(body))
	if err != nil {
		return ProbeResponse{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return ProbeResponse{}, fmt.Errorf("runner TCP probe request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return ProbeResponse{}, fmt.Errorf("runner rejected TCP probe: status %d", resp.StatusCode)
	}
	var result ProbeResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxRunnerHTTPResponsePayload)).Decode(&result); err != nil {
		return ProbeResponse{}, fmt.Errorf("decode Runner TCP probe response: %w", err)
	}
	return result, nil
}

// Execute issues a one-time command capability and invokes the configured
// Runner. The timeout is carried in both the capability lifetime and request.
func (c *Client) Execute(ctx context.Context, taskID, intentID int64, command string, timeoutMS int) (CommandResponse, error) {
	if c == nil || c.signer == nil {
		return CommandResponse{}, fmt.Errorf("runner client is unavailable")
	}
	lifetime := 150 * time.Second
	if timeoutMS > 0 {
		lifetime = time.Duration(timeoutMS)*time.Millisecond + 30*time.Second
	}
	request := CommandRequest{Command: command, TimeoutMS: timeoutMS}
	capability, err := c.signer.IssueCommand(taskID, intentID, request, lifetime)
	if err != nil {
		return CommandResponse{}, err
	}
	request.Capability = capability
	body, err := json.Marshal(request)
	if err != nil {
		return CommandResponse{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+"/v1/commands", bytes.NewReader(body))
	if err != nil {
		return CommandResponse{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return CommandResponse{}, fmt.Errorf("runner request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return CommandResponse{}, fmt.Errorf("runner rejected command: status %d", resp.StatusCode)
	}
	var output CommandResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxCommandOutput+4096)).Decode(&output); err != nil {
		return CommandResponse{}, fmt.Errorf("decode runner response: %w", err)
	}
	return output, nil
}

// RevokeTask invalidates capabilities issued before this call and terminates the
// Runner's currently executing process groups for the task.
func (c *Client) RevokeTask(ctx context.Context, taskID int64) error {
	if c == nil || c.signer == nil {
		return fmt.Errorf("runner client is unavailable")
	}
	capability, err := c.signer.IssueTaskRevocation(taskID, 30*time.Second)
	if err != nil {
		return err
	}
	body, err := json.Marshal(clientRevokeRequest{Capability: capability})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+"/v1/tasks/revoke", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("runner revoke request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("runner rejected task revocation: status %d", resp.StatusCode)
	}
	return nil
}

// PauseTask freezes the task's dedicated sandbox after the Runner drains its work.
func (c *Client) PauseTask(ctx context.Context, taskID int64) error {
	return c.taskLifecycleRequest(ctx, taskID, OperationPauseTask, "/v1/tasks/pause")
}

// ResumeTask unfreezes the task's dedicated sandbox before execution is admitted.
func (c *Client) ResumeTask(ctx context.Context, taskID int64) error {
	return c.taskLifecycleRequest(ctx, taskID, OperationResumeTask, "/v1/tasks/resume")
}

func (c *Client) taskLifecycleRequest(ctx context.Context, taskID int64, operation, path string) error {
	if c == nil || c.signer == nil {
		return fmt.Errorf("runner client is unavailable")
	}
	var capability string
	var err error
	switch operation {
	case OperationPauseTask:
		capability, err = c.signer.IssueTaskPause(taskID, 30*time.Second)
	case OperationResumeTask:
		capability, err = c.signer.IssueTaskResume(taskID, 30*time.Second)
	default:
		return fmt.Errorf("invalid task lifecycle operation")
	}
	if err != nil {
		return err
	}
	body, err := json.Marshal(clientRevokeRequest{Capability: capability})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("runner task lifecycle request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("runner rejected task lifecycle request: status %d", resp.StatusCode)
	}
	return nil
}

// CloseTask stops a task boundary and removes its Runner-only scratch tree.
func (c *Client) CloseTask(ctx context.Context, taskID int64) error {
	return c.CloseTaskWithCause(ctx, taskID, TaskDestructionCauseClosed)
}

// CloseTaskWithCause stops a task boundary with a fixed lifecycle reason. The
// reason is classification-only and is validated before it leaves the control plane.
func (c *Client) CloseTaskWithCause(ctx context.Context, taskID int64, cause string) error {
	if c == nil || c.signer == nil {
		return fmt.Errorf("runner client is unavailable")
	}
	cause, err := NormalizeTaskDestructionCause(cause)
	if err != nil {
		return err
	}
	capability, err := c.signer.IssueTaskClose(taskID, 30*time.Second)
	if err != nil {
		return err
	}
	body, err := json.Marshal(clientRevokeRequest{Capability: capability, Cause: cause})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+"/v1/tasks/close", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("runner close request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("runner rejected task close: status %d", resp.StatusCode)
	}
	return nil
}
