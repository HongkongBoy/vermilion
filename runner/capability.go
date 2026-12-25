// Package runner defines the narrow command-execution protocol used by an
// 蜜罐识别与规避 Worker Runner. It deliberately has no dependency on database,
// LLM, HTTP API, or agent packages.
package runner

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	// ProtocolVersion prevents control-plane and Runner binaries with incompatible
	// capability claims from being paired during a rolling deployment.
	ProtocolVersion = 7
	commandAudience = "artex-worker-command/v7"
)

const (
	OperationCommand              = "command"
	OperationFile                 = "file"
	OperationArtifact             = "artifact"
	OperationHTTP                 = "http"
	OperationProbe                = "probe"
	OperationEgress               = "egress"
	OperationRevokeTask           = "revoke_task"
	OperationCloseTask            = "close_task"
	OperationPauseTask            = "pause_task"
	OperationResumeTask           = "resume_task"
	OperationUpdateSandboxProfile = "update_sandbox_profile"

	operationCommand              = OperationCommand
	operationFile                 = OperationFile
	operationArtifact             = OperationArtifact
	operationHTTP                 = OperationHTTP
	operationProbe                = OperationProbe
	operationEgress               = OperationEgress
	operationRevokeTask           = OperationRevokeTask
	operationCloseTask            = OperationCloseTask
	operationPauseTask            = OperationPauseTask
	operationResumeTask           = OperationResumeTask
	operationUpdateSandboxProfile = OperationUpdateSandboxProfile
)

// EgressCapabilityHeader is accepted only by the Sandbox egress proxy and is
// stripped before traffic reaches the recording proxy or target service.
const EgressCapabilityHeader = "X-Artex-Egress-Capability"

// Capability is a short-lived, single-command authorization. The Runner sees
// only a public-key-verifiable claim; issuing it requires the private key that
// remains in the control plane data directory.
type Capability struct {
	Version     int             `json:"v"`
	Audience    string          `json:"aud"`
	ID          string          `json:"jti"`
	TaskID      int64           `json:"task_id"`
	IntentID    int64           `json:"intent_id"`
	Operation   string          `json:"op"`
	RequestHash string          `json:"req_hash,omitempty"`
	Sandbox     *SandboxProfile `json:"sandbox,omitempty"`
	IssuedAt    int64           `json:"iat"`
	ExpiresAt   int64           `json:"exp"`
}

// SandboxProfile carries operator-approved limits in the signed capability so
// the Docker-owning Supervisor can enforce them without control-plane access.
type SandboxProfile struct {
	Revision         int64 `json:"revision,omitempty"`
	CPUCores         int   `json:"cpu_cores"`
	MemoryGiB        int   `json:"memory_gib"`
	PIDs             int   `json:"pids"`
	ArtifactTotalGiB int   `json:"artifact_total_gib"`
	ArtifactMaxFiles int   `json:"artifact_max_files"`
}

func DefaultSandboxProfile() SandboxProfile {
	return SandboxProfile{CPUCores: 1, MemoryGiB: 1, PIDs: 256, ArtifactTotalGiB: 2, ArtifactMaxFiles: 256}
}

func (p SandboxProfile) Validate() error {
	if p.Revision < 0 {
		return fmt.Errorf("沙箱配置版本不能为负数")
	}
	if p.CPUCores < 1 || p.CPUCores > 8 {
		return fmt.Errorf("CPU 核数须在 1 到 8 之间")
	}
	if p.MemoryGiB < 1 || p.MemoryGiB > 16 {
		return fmt.Errorf("内存须在 1 到 16 GiB 之间")
	}
	if p.PIDs < 128 || p.PIDs > 4096 {
		return fmt.Errorf("最大进程/线程数须在 128 到 4096 之间")
	}
	if p.ArtifactTotalGiB < 1 || p.ArtifactTotalGiB > 16 {
		return fmt.Errorf("单任务产物总量须在 1 到 16 GiB 之间")
	}
	if p.ArtifactMaxFiles < 1 || p.ArtifactMaxFiles > 4096 {
		return fmt.Errorf("单任务产物文件数须在 1 到 4096 之间")
	}
	return nil
}

// EgressRequest is the connection identity bound to a capability used at the
// Sandbox egress boundary. It never carries command text or HTTP content.
type EgressRequest struct {
	Host   string
	Port   int
	Scheme string
}

// Signer issues command capabilities for a configured remote Runner.
type Signer struct {
	private ed25519.PrivateKey
	sandbox *SandboxProfile
}

// Verifier is the public-key-only half of the capability protocol. A Sandbox
// Supervisor uses it to route an already-signed request to the correct task
// Runner without gaining the ability to mint capabilities itself.
type Verifier struct{ public ed25519.PublicKey }

// LoadVerifier reads only the public key that may be mounted into a Runner or
// Supervisor. It never accesses control-plane signing material.
func LoadVerifier(publicKeyPath string) (*Verifier, error) {
	public, err := loadPublicKey(publicKeyPath)
	if err != nil {
		return nil, fmt.Errorf("load runner public key: %w", err)
	}
	return &Verifier{public: public}, nil
}

// Verify validates the signature, audience, expiry and operation shape. It does
// not consume the capability: the receiving task Runner remains the authority
// that binds and consumes an exact command or file request.
func (v *Verifier) Verify(raw string) (Capability, error) {
	if v == nil {
		return Capability{}, fmt.Errorf("runner verifier is unavailable")
	}
	return verifyCapability(v.public, raw, time.Now())
}

// VerifyEgress checks that raw authorizes exactly one HTTP(S) destination.
func (v *Verifier) VerifyEgress(raw string, request EgressRequest) (Capability, error) {
	claim, err := v.Verify(raw)
	if err != nil || claim.Operation != operationEgress {
		return Capability{}, fmt.Errorf("invalid runner egress capability")
	}
	requestHash, err := egressRequestHash(request)
	if err != nil || !capabilityBindsRequest(claim, requestHash) {
		return Capability{}, fmt.Errorf("runner egress capability does not match destination")
	}
	return claim, nil
}

// LoadOrCreateSigner keeps its private key under control-plane storage and
// writes only the matching public key to a separately mounted location.
func LoadOrCreateSigner(privatePath, publicPath string) (*Signer, error) {
	if strings.TrimSpace(privatePath) == "" || strings.TrimSpace(publicPath) == "" {
		return nil, fmt.Errorf("runner key paths are required")
	}
	var err error
	privatePath, publicPath, err = separateKeyPaths(privatePath, publicPath)
	if err != nil {
		return nil, err
	}
	private, err := loadPrivateKey(privatePath)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if private == nil {
		if err := os.MkdirAll(filepath.Dir(privatePath), 0o700); err != nil {
			return nil, fmt.Errorf("create runner private-key directory: %w", err)
		}
		_, private, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate runner signing key: %w", err)
		}
		if err := writeKeyFile(privatePath, []byte(base64.RawStdEncoding.EncodeToString(private)), 0o600); err != nil {
			return nil, fmt.Errorf("write runner private key: %w", err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(publicPath), 0o755); err != nil {
		return nil, fmt.Errorf("create runner public-key directory: %w", err)
	}
	public := private.Public().(ed25519.PublicKey)
	if err := writeKeyFile(publicPath, []byte(base64.RawStdEncoding.EncodeToString(public)), 0o644); err != nil {
		return nil, fmt.Errorf("write runner public key: %w", err)
	}
	return &Signer{private: private}, nil
}

// separateKeyPaths prevents a public-key volume from being rooted in the
// control-plane private-key directory. Mounting that directory into a Runner
// would otherwise disclose the signing key even if the intended file is public.
func separateKeyPaths(privatePath, publicPath string) (string, string, error) {
	privateAbs, err := filepath.Abs(filepath.Clean(privatePath))
	if err != nil {
		return "", "", fmt.Errorf("resolve runner private-key path: %w", err)
	}
	publicAbs, err := filepath.Abs(filepath.Clean(publicPath))
	if err != nil {
		return "", "", fmt.Errorf("resolve runner public-key path: %w", err)
	}
	if pathWithin(filepath.Dir(privateAbs), publicAbs) {
		return "", "", fmt.Errorf("runner public-key path must be outside the private-key directory")
	}
	return privateAbs, publicAbs, nil
}

func pathWithin(parent, candidate string) bool {
	rel, err := filepath.Rel(parent, candidate)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) && !filepath.IsAbs(rel))
}

func loadPrivateKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	decoded, err := base64.RawStdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(decoded) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid runner private key")
	}
	return ed25519.PrivateKey(decoded), nil
}

func writeKeyFile(path string, body []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".runner-key-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(body, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// IssueCommand returns a signed, short-lived capability bound to one command
// request. The Runner consumes it once for the lifetime of its process.
func (s *Signer) IssueCommand(taskID, intentID int64, request CommandRequest, lifetime time.Duration) (string, error) {
	if taskID <= 0 || intentID < 0 {
		return "", fmt.Errorf("task id must be positive and intent id cannot be negative")
	}
	requestHash, err := commandRequestHash(request)
	if err != nil {
		return "", err
	}
	return s.issue(Capability{TaskID: taskID, IntentID: intentID, Operation: operationCommand, RequestHash: requestHash}, lifetime)
}

// IssueFile authorizes one exact operation against the caller's task/intent
// scratch. It never grants access to a control-plane path or another task's
// scratch.
func (s *Signer) IssueFile(taskID, intentID int64, request FileRequest, lifetime time.Duration) (string, error) {
	if taskID <= 0 || intentID < 0 {
		return "", fmt.Errorf("task id must be positive and intent id cannot be negative")
	}
	requestHash, err := fileRequestHash(request)
	if err != nil {
		return "", err
	}
	return s.issue(Capability{TaskID: taskID, IntentID: intentID, Operation: operationFile, RequestHash: requestHash}, lifetime)
}

// IssueArtifact authorizes one exact binary file read from task-local Runner
// scratch. It never grants access to a control-plane path or another task.
func (s *Signer) IssueArtifact(taskID, intentID int64, request ArtifactRequest, lifetime time.Duration) (string, error) {
	if taskID <= 0 || intentID < 0 {
		return "", fmt.Errorf("task id must be positive and intent id cannot be negative")
	}
	requestHash, err := artifactRequestHash(request)
	if err != nil {
		return "", err
	}
	return s.issue(Capability{TaskID: taskID, IntentID: intentID, Operation: operationArtifact, RequestHash: requestHash}, lifetime)
}

// IssueHTTP authorizes one exact HTTP request from the task Runner. It binds the
// rendered request before it reaches the isolated network boundary.
func (s *Signer) IssueHTTP(taskID, intentID int64, request HTTPRequest, lifetime time.Duration) (string, error) {
	if taskID <= 0 || intentID < 0 {
		return "", fmt.Errorf("task id must be positive and intent id cannot be negative")
	}
	requestHash, err := httpRequestHash(request)
	if err != nil {
		return "", err
	}
	return s.issue(Capability{TaskID: taskID, IntentID: intentID, Operation: operationHTTP, RequestHash: requestHash}, lifetime)
}

// IssueEgress authorizes one intent-bound HTTP(S) destination at the Sandbox
// boundary. The Runner can forward it but cannot mint or retarget it.
func (s *Signer) IssueEgress(taskID, intentID int64, request EgressRequest, lifetime time.Duration) (string, error) {
	if taskID <= 0 || intentID <= 0 {
		return "", fmt.Errorf("task and intent ids must be positive")
	}
	requestHash, err := egressRequestHash(request)
	if err != nil {
		return "", err
	}
	return s.issue(Capability{TaskID: taskID, IntentID: intentID, Operation: operationEgress, RequestHash: requestHash}, lifetime)
}

// IssueTaskRevocation authorizes invalidating all previously issued capabilities
// for one task and stopping its currently running commands.
func (s *Signer) IssueTaskRevocation(taskID int64, lifetime time.Duration) (string, error) {
	if taskID <= 0 {
		return "", fmt.Errorf("task id must be positive")
	}
	return s.issue(Capability{TaskID: taskID, Operation: operationRevokeTask}, lifetime)
}

// IssueTaskClose authorizes terminating a task's processes and deleting only
// its dedicated Runner scratch tree.
func (s *Signer) IssueTaskClose(taskID int64, lifetime time.Duration) (string, error) {
	if taskID <= 0 {
		return "", fmt.Errorf("task id must be positive")
	}
	return s.issue(Capability{TaskID: taskID, Operation: operationCloseTask}, lifetime)
}

// IssueTaskPause authorizes freezing only the task's already-owned sandbox.
func (s *Signer) IssueTaskPause(taskID int64, lifetime time.Duration) (string, error) {
	if taskID <= 0 {
		return "", fmt.Errorf("task id must be positive")
	}
	return s.issue(Capability{TaskID: taskID, Operation: operationPauseTask}, lifetime)
}

// IssueTaskResume authorizes unfreezing only the task's already-owned sandbox.
func (s *Signer) IssueTaskResume(taskID int64, lifetime time.Duration) (string, error) {
	if taskID <= 0 {
		return "", fmt.Errorf("task id must be positive")
	}
	return s.issue(Capability{TaskID: taskID, Operation: operationResumeTask}, lifetime)
}

// IssueSandboxProfile authorizes the Supervisor to update only this task's
// resource limits. The profile remains bound to the signed capability.
func (s *Signer) IssueSandboxProfile(taskID int64, profile SandboxProfile, lifetime time.Duration) (string, error) {
	if taskID <= 0 {
		return "", fmt.Errorf("task id must be positive")
	}
	if err := profile.Validate(); err != nil {
		return "", err
	}
	if s == nil {
		return "", fmt.Errorf("runner signer is unavailable")
	}
	signer := *s
	signer.sandbox = &profile
	return signer.issue(Capability{TaskID: taskID, Operation: operationUpdateSandboxProfile}, lifetime)
}

func (s *Signer) issue(claim Capability, lifetime time.Duration) (string, error) {
	if s == nil || len(s.private) != ed25519.PrivateKeySize {
		return "", fmt.Errorf("runner signer is unavailable")
	}
	if s.sandbox != nil {
		if err := s.sandbox.Validate(); err != nil {
			return "", err
		}
		profile := *s.sandbox
		claim.Sandbox = &profile
	}
	if lifetime <= 0 || lifetime > 11*time.Minute {
		lifetime = 11 * time.Minute
	}
	id := make([]byte, 18)
	if _, err := rand.Read(id); err != nil {
		return "", fmt.Errorf("generate runner capability id: %w", err)
	}
	now := time.Now()
	claim.Version = ProtocolVersion
	claim.Audience = commandAudience
	claim.ID = base64.RawURLEncoding.EncodeToString(id)
	claim.IssuedAt = now.UnixNano()
	claim.ExpiresAt = now.Add(lifetime).UnixNano()
	payload, err := json.Marshal(claim)
	if err != nil {
		return "", err
	}
	sig := ed25519.Sign(s.private, payload)
	return base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func loadPublicKey(path string) (ed25519.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	decoded, err := base64.RawStdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(decoded) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid runner public key")
	}
	return ed25519.PublicKey(decoded), nil
}

func verifyCapability(public ed25519.PublicKey, raw string, now time.Time) (Capability, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 2 {
		return Capability{}, fmt.Errorf("invalid runner capability")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Capability{}, fmt.Errorf("invalid runner capability payload")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || !ed25519.Verify(public, payload, sig) {
		return Capability{}, fmt.Errorf("invalid runner capability signature")
	}
	var claim Capability
	if err := json.Unmarshal(payload, &claim); err != nil {
		return Capability{}, fmt.Errorf("invalid runner capability claim")
	}
	if claim.Version != ProtocolVersion || claim.Audience != commandAudience || claim.ID == "" || claim.TaskID <= 0 ||
		claim.IssuedAt <= 0 || claim.ExpiresAt <= now.UnixNano() {
		return Capability{}, fmt.Errorf("runner capability is invalid or expired")
	}
	if claim.Sandbox != nil {
		if err := claim.Sandbox.Validate(); err != nil {
			return Capability{}, fmt.Errorf("runner sandbox profile is invalid: %w", err)
		}
	}
	switch claim.Operation {
	case operationCommand, operationFile, operationArtifact, operationHTTP, operationProbe:
		// intent=0 is reserved for a task's human-facing main-agent scratch;
		// positive ids remain isolated worker intent directories.
		if claim.IntentID < 0 || claim.RequestHash == "" {
			return Capability{}, fmt.Errorf("runner operation capability is invalid")
		}
	case operationEgress:
		if claim.IntentID <= 0 || claim.RequestHash == "" {
			return Capability{}, fmt.Errorf("runner egress capability is invalid")
		}
	case operationRevokeTask, operationCloseTask, operationPauseTask, operationResumeTask:
		if claim.IntentID != 0 || claim.RequestHash != "" {
			return Capability{}, fmt.Errorf("runner revocation capability is invalid")
		}
	case operationUpdateSandboxProfile:
		if claim.IntentID != 0 || claim.RequestHash != "" || claim.Sandbox == nil {
			return Capability{}, fmt.Errorf("runner sandbox profile capability is invalid")
		}
	default:
		return Capability{}, fmt.Errorf("runner capability operation is invalid")
	}
	return claim, nil
}

// IssueProbe authorizes one exact, read-only TCP service observation.
func (s *Signer) IssueProbe(taskID, intentID int64, request ProbeRequest, lifetime time.Duration) (string, error) {
	if taskID <= 0 || intentID <= 0 {
		return "", fmt.Errorf("task and intent ids must be positive")
	}
	requestHash, err := probeRequestHash(request)
	if err != nil {
		return "", err
	}
	return s.issue(Capability{TaskID: taskID, IntentID: intentID, Operation: operationProbe, RequestHash: requestHash}, lifetime)
}

func commandRequestHash(request CommandRequest) (string, error) {
	return requestHash(struct {
		Command   string `json:"command"`
		TimeoutMS int    `json:"timeout_ms"`
	}{Command: request.Command, TimeoutMS: request.TimeoutMS})
}

func fileRequestHash(request FileRequest) (string, error) {
	return requestHash(struct {
		Operation    string `json:"operation"`
		Path         string `json:"path"`
		Content      string `json:"content"`
		ExpectedSize int64  `json:"expected_size"`
		OldString    string `json:"old_string"`
		NewString    string `json:"new_string"`
		ReplaceAll   bool   `json:"replace_all"`
		Offset       int    `json:"offset"`
		Limit        int    `json:"limit"`
	}{
		Operation:    request.Operation,
		Path:         request.Path,
		Content:      request.Content,
		ExpectedSize: request.ExpectedSize,
		OldString:    request.OldString,
		NewString:    request.NewString,
		ReplaceAll:   request.ReplaceAll,
		Offset:       request.Offset,
		Limit:        request.Limit,
	})
}

func artifactRequestHash(request ArtifactRequest) (string, error) {
	return requestHash(struct {
		Path string `json:"path"`
	}{Path: request.Path})
}

func httpRequestHash(request HTTPRequest) (string, error) {
	return requestHash(struct {
		EgressCapability        string            `json:"egress_capability"`
		CaptureHoneypotEvidence bool              `json:"capture_honeypot_evidence"`
		AllowInvalidTLSCert     bool              `json:"allow_invalid_tls_cert"`
		Method                  string            `json:"method"`
		URL                     string            `json:"url"`
		Headers                 map[string]string `json:"headers"`
		Body                    string            `json:"body"`
		TimeoutMS               int               `json:"timeout_ms"`
		Proxy                   string            `json:"proxy"`
	}{
		EgressCapability: request.EgressCapability, CaptureHoneypotEvidence: request.CaptureHoneypotEvidence,
		AllowInvalidTLSCert: request.AllowInvalidTLSCert,
		Method:              request.Method, URL: request.URL, Headers: request.Headers,
		Body: request.Body, TimeoutMS: request.TimeoutMS, Proxy: request.Proxy,
	})
}

// EgressRequestForURL canonicalizes a custom HTTP URL into the facts an HTTP
// proxy can observe for direct requests and CONNECT tunnels alike.
func EgressRequestForURL(rawURL string) (EgressRequest, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u == nil {
		return EgressRequest{}, fmt.Errorf("invalid egress URL")
	}
	port := 0
	if rawPort := u.Port(); rawPort != "" {
		port, err = strconv.Atoi(rawPort)
		if err != nil {
			return EgressRequest{}, fmt.Errorf("invalid egress URL port")
		}
	}
	return NewEgressRequest(u.Hostname(), port, u.Scheme)
}

// NewEgressRequest validates and normalizes the exact destination seen by the
// Sandbox egress proxy.
func NewEgressRequest(host string, port int, scheme string) (EgressRequest, error) {
	host = strings.Trim(strings.TrimSpace(strings.ToLower(host)), "[]")
	scheme = strings.ToLower(strings.TrimSpace(scheme))
	if scheme != "http" && scheme != "https" {
		return EgressRequest{}, fmt.Errorf("egress scheme must be http or https")
	}
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	} else {
		host = strings.TrimSuffix(host, ".")
		if host == "" || strings.ContainsAny(host, "/@ ") {
			return EgressRequest{}, fmt.Errorf("egress host is invalid")
		}
	}
	if port == 0 {
		if scheme == "https" {
			port = 443
		} else {
			port = 80
		}
	}
	if port < 1 || port > 65535 {
		return EgressRequest{}, fmt.Errorf("egress port is invalid")
	}
	return EgressRequest{Host: host, Port: port, Scheme: scheme}, nil
}

func egressRequestHash(request EgressRequest) (string, error) {
	normalized, err := NewEgressRequest(request.Host, request.Port, request.Scheme)
	if err != nil {
		return "", err
	}
	return requestHash(normalized)
}

func requestHash(value any) (string, error) {
	payload, err := json.Marshal(value)
	if err != nil {
		return "", fmt.Errorf("encode runner request binding: %w", err)
	}
	digest := sha256.Sum256(payload)
	return base64.RawURLEncoding.EncodeToString(digest[:]), nil
}

func capabilityBindsRequest(claim Capability, requestHash string) bool {
	return subtle.ConstantTimeCompare([]byte(claim.RequestHash), []byte(requestHash)) == 1
}
