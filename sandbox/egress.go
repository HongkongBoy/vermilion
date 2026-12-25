package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"vermilion/db"
	"vermilion/honeypotrules"
	"vermilion/runner"
)

const (
	maxEgressAdminRequestBytes   = 8 << 10
	maxEgressHoneypotReportBytes = 192 << 10
	egressPolicyTimeout          = 3 * time.Second
	egressConnectionDrainTimeout = 4 * time.Second
	egressProxyTokenLifetime     = 30 * time.Second
	maxEgressDenyReportsPerTask  = 1024
	sandboxHoneypotReportHost    = "sandbox-honeypot.invalid"
	sandboxHoneypotReportPath    = "/v1/report"
	sandboxHoneypotPathCheckPath = "/v1/check-target-path"
	sandboxHoneypotHeader        = "X-Sandbox-Honeypot-Detection"
	sandboxRuleReportPath        = "/v1/deny-rule"
)

type egressDialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

type sandboxProxyTokenClaims struct {
	TaskID         int64  `json:"task_id"`
	IntentID       int64  `json:"intent_id,omitempty"`
	RunnerIP       string `json:"runner_ip"`
	Generation     uint64 `json:"generation"`
	Host           string `json:"host"`
	Port           int    `json:"port"`
	Scheme         string `json:"scheme"`
	Method         string `json:"method"`
	ResolvedIP     string `json:"resolved_ip,omitempty"`
	HTTPHost       string `json:"http_host,omitempty"`
	DetectHoneypot bool   `json:"detect_honeypot,omitempty"`
	TargetAsset    bool   `json:"target_asset,omitempty"`
	Expires        int64  `json:"expires"`
}

// EgressPolicyRequest contains task identity, destination authority, a
// sanitized HTTP path, and an ephemeral digest of the exact request target.
// Command text, request bodies, and Runner capabilities never reach the
// control-plane policy endpoint.
type EgressPolicyRequest struct {
	TaskID            int64  `json:"task_id"`
	IntentID          int64  `json:"intent_id,omitempty"`
	Host              string `json:"host"`
	Port              int    `json:"port"`
	Scheme            string `json:"scheme"`
	Method            string `json:"method,omitempty"`
	ResolvedIP        string `json:"resolved_ip,omitempty"`
	TargetPath        string `json:"target_path,omitempty"`
	TargetFingerprint string `json:"target_fingerprint,omitempty"`
}

// EgressPolicyResponse is deliberately narrow so a denied connection cannot
// turn the egress gateway into a task metadata oracle.
type EgressPolicyResponse struct {
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason,omitempty"`
	// Code is a fixed machine classification used only for gateway responses to
	// the Runner; Reason remains the operator-facing text.
	Code           string `json:"code,omitempty"`
	DetectHoneypot bool   `json:"detect_honeypot,omitempty"`
	TargetAsset    bool   `json:"target_asset,omitempty"`
}

// EgressHoneypotReport carries a bounded detector clue and evidence tied to the
// authority bound by the short-lived egress capability.
type EgressHoneypotReport struct {
	TaskID        int64                                `json:"task_id"`
	IntentID      int64                                `json:"intent_id,omitempty"`
	Host          string                               `json:"host"`
	Port          int                                  `json:"port"`
	Scheme        string                               `json:"scheme"`
	Signal        string                               `json:"signal"`
	Confidence    string                               `json:"confidence"`
	Redirects     []runner.HoneypotRedirectDestination `json:"redirects,omitempty"`
	TargetURL     string                               `json:"target_url,omitempty"`
	RequestMethod string                               `json:"request_method,omitempty"`
	Evidence      *runner.HoneypotEvidence             `json:"evidence,omitempty"`
}

type EgressNetworkPoolRequest struct {
	TaskID int64  `json:"task_id"`
	Subnet string `json:"subnet"`
}

// EgressDenyReport preserves task-visible auditing for hard gateway denials.
// TargetPath contains a sanitized path only; query strings and payloads never
// cross into the control plane.
type EgressDenyReport struct {
	TaskID     int64  `json:"task_id"`
	IntentID   int64  `json:"intent_id,omitempty"`
	Category   string `json:"category"`
	RuleID     string `json:"rule_id,omitempty"`
	Host       string `json:"host,omitempty"`
	Port       int    `json:"port,omitempty"`
	TargetPath string `json:"target_path,omitempty"`
}

// EgressPolicyAuthorizer makes one fail-closed decision for each requested
// destination. Implementations must not cache allow decisions because task scope
// and interception rules may change while a Runner remains alive.
type EgressPolicyAuthorizer interface {
	Authorize(context.Context, EgressPolicyRequest) (EgressPolicyResponse, error)
	Ready(context.Context) error
}

type egressPolicyDenyReporter interface {
	ReportDenied(context.Context, EgressDenyReport) error
}

type egressTargetHoneypotReporter interface {
	ReportTargetHoneypot(context.Context, EgressHoneypotReport) error
}

type egressNetworkPolicyAuthorizer interface {
	AuthorizeNetworkPool(context.Context, EgressNetworkPoolRequest) (EgressPolicyResponse, error)
}

// HTTPPolicyAuthorizer invokes the control-plane-only policy endpoint. It uses a
// deployment secret distinct from both console JWTs and Runner capabilities.
type HTTPPolicyAuthorizer struct {
	endpoint string
	token    string
	http     *http.Client
}

func NewHTTPPolicyAuthorizer(endpoint, token string) (*HTTPPolicyAuthorizer, error) {
	return NewHTTPPolicyAuthorizerWithTLS(endpoint, token, nil)
}

// NewHTTPPolicyAuthorizerWithTLS protects the egress-to-control-plane policy
// link with a deployment-owned CA and optional client certificate.
func NewHTTPPolicyAuthorizerWithTLS(endpoint, token string, tlsConfig *tls.Config) (*HTTPPolicyAuthorizer, error) {
	endpoint = strings.TrimRight(strings.TrimSpace(endpoint), "/")
	token = strings.TrimSpace(token)
	if _, err := validControlPlaneURL(endpoint, "sandbox egress policy endpoint"); err != nil {
		return nil, err
	}
	if token == "" {
		return nil, fmt.Errorf("sandbox egress policy token is required")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	if tlsConfig != nil {
		transport.TLSClientConfig = tlsConfig.Clone()
	}
	return &HTTPPolicyAuthorizer{
		endpoint: endpoint,
		token:    token,
		http: &http.Client{
			Timeout:   egressPolicyTimeout,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("sandbox egress policy redirects are not allowed")
			},
		},
	}, nil
}

func validControlPlaneURL(endpoint, label string) (*url.URL, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%s is invalid", label)
	}
	if u.Scheme == "http" {
		ip, err := netip.ParseAddr(u.Hostname())
		if err != nil || !ip.IsLoopback() {
			return nil, fmt.Errorf("%s must use HTTPS outside loopback", label)
		}
	}
	return u, nil
}

func (a *HTTPPolicyAuthorizer) Ready(ctx context.Context) error {
	if a == nil || a.http == nil {
		return errors.New("sandbox egress policy authorizer is unavailable")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.endpoint+"/health", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	resp, err := a.http.Do(req)
	if err != nil {
		return fmt.Errorf("sandbox egress policy health: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("sandbox egress policy health: status %d", resp.StatusCode)
	}
	var body struct {
		Ready bool `json:"ready"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&body); err != nil || !body.Ready {
		return errors.New("sandbox egress policy is not ready")
	}
	return nil
}

func (a *HTTPPolicyAuthorizer) Authorize(ctx context.Context, input EgressPolicyRequest) (EgressPolicyResponse, error) {
	if a == nil || a.http == nil {
		return EgressPolicyResponse{}, errors.New("sandbox egress policy authorizer is unavailable")
	}
	body, err := json.Marshal(input)
	if err != nil {
		return EgressPolicyResponse{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.endpoint+"/authorize", strings.NewReader(string(body)))
	if err != nil {
		return EgressPolicyResponse{}, err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.http.Do(req)
	if err != nil {
		return EgressPolicyResponse{}, fmt.Errorf("sandbox egress policy request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return EgressPolicyResponse{}, fmt.Errorf("sandbox egress policy request: status %d", resp.StatusCode)
	}
	var result EgressPolicyResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&result); err != nil {
		return EgressPolicyResponse{}, fmt.Errorf("decode sandbox egress policy response: %w", err)
	}
	return result, nil
}

func (a *HTTPPolicyAuthorizer) AuthorizeNetworkPool(ctx context.Context, input EgressNetworkPoolRequest) (EgressPolicyResponse, error) {
	if a == nil || a.http == nil {
		return EgressPolicyResponse{}, errors.New("sandbox egress policy authorizer is unavailable")
	}
	body, err := json.Marshal(input)
	if err != nil {
		return EgressPolicyResponse{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.endpoint+"/network-pool", strings.NewReader(string(body)))
	if err != nil {
		return EgressPolicyResponse{}, err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.http.Do(req)
	if err != nil {
		return EgressPolicyResponse{}, fmt.Errorf("sandbox network pool policy request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return EgressPolicyResponse{}, fmt.Errorf("sandbox network pool policy request: status %d", resp.StatusCode)
	}
	var result EgressPolicyResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&result); err != nil {
		return EgressPolicyResponse{}, fmt.Errorf("decode sandbox network pool policy response: %w", err)
	}
	return result, nil
}

func (a *HTTPPolicyAuthorizer) ReportDenied(ctx context.Context, input EgressDenyReport) error {
	if a == nil || a.http == nil {
		return errors.New("sandbox egress policy authorizer is unavailable")
	}
	body, err := json.Marshal(input)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.endpoint+"/denied", strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.http.Do(req)
	if err != nil {
		return fmt.Errorf("sandbox egress denial report: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("sandbox egress denial report: status %d", resp.StatusCode)
	}
	return nil
}

func (a *HTTPPolicyAuthorizer) ReportTargetHoneypot(ctx context.Context, input EgressHoneypotReport) error {
	if a == nil || a.http == nil {
		return errors.New("sandbox egress policy authorizer is unavailable")
	}
	body, err := json.Marshal(input)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.endpoint+"/honeypot", strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.http.Do(req)
	if err != nil {
		return fmt.Errorf("sandbox target honeypot report: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("sandbox target honeypot report: status %d", resp.StatusCode)
	}
	return nil
}

// EgressProxyConfig is deployment-owned. ListenAddr is attached only to the
// internal Sandbox network; AdminAddr belongs on a separate control network or
// loopback listener which task containers cannot reach.
type EgressProxyConfig struct {
	ListenAddr          string
	SocksAddr           string
	AdminAddr           string
	UpstreamAddr        string
	AdminToken          string
	PolicyEndpoint      string
	PolicyToken         string
	TrafficProxyURL     string
	ProtectedCIDRs      []string
	PolicyTLS           *tls.Config
	AdminTLS            *tls.Config
	RunnerPublicKeyPath string
}

type egressRegistration struct {
	taskID     int64
	supervisor string
	generation uint64
	holdID     string
}

type egressRequest struct {
	registration egressRegistration
	cancel       context.CancelFunc
	done         chan struct{}
	established  bool
}

// EgressProxy is the only process joined to both the Sandbox and external/control
// networks. It identifies a Runner by Docker-assigned source IP and asks the
// control plane for every outbound destination decision.
type EgressProxy struct {
	policy              EgressPolicyAuthorizer
	adminToken          string
	trafficProxyAddress string
	protected           []netip.Prefix
	egressVerifier      *runner.Verifier

	mu               sync.RWMutex
	registrations    map[netip.Addr]egressRegistration
	socksConnections map[net.Conn]socksConnection
	activeRequests   map[uint64]egressRequest
	nextGeneration   uint64
	nextRequest      uint64
	deniedMu         sync.Mutex
	denied           map[string]struct{}
	deniedCount      map[int64]int
	capabilityMu     sync.Mutex
	usedCapabilities map[string]int64

	resolver func(context.Context, string) ([]netip.Addr, error)
	dialer   egressDialer
	tokenKey [32]byte
}

func NewEgressProxy(cfg EgressProxyConfig) (*EgressProxy, error) {
	policy, err := NewHTTPPolicyAuthorizerWithTLS(cfg.PolicyEndpoint, cfg.PolicyToken, cfg.PolicyTLS)
	if err != nil {
		return nil, err
	}
	return newEgressProxy(cfg, policy)
}

func newEgressProxy(cfg EgressProxyConfig, policy EgressPolicyAuthorizer) (*EgressProxy, error) {
	if strings.TrimSpace(cfg.ListenAddr) == "" || strings.TrimSpace(cfg.AdminAddr) == "" || strings.TrimSpace(cfg.UpstreamAddr) == "" {
		return nil, errors.New("sandbox egress data, admin, and upstream listen addresses are required")
	}
	if strings.TrimSpace(cfg.AdminToken) == "" {
		return nil, errors.New("sandbox egress admin token is required")
	}
	if policy == nil {
		return nil, errors.New("sandbox egress policy authorizer is required")
	}
	_, trafficProxyAddress, err := parseTrafficProxyURL(cfg.TrafficProxyURL)
	if err != nil {
		return nil, err
	}
	protected := make([]netip.Prefix, 0, len(cfg.ProtectedCIDRs))
	for _, raw := range cfg.ProtectedCIDRs {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("sandbox protected CIDR is invalid: %w", err)
		}
		protected = append(protected, prefix.Masked())
	}
	if len(protected) == 0 {
		return nil, errors.New("at least one sandbox protected CIDR is required")
	}
	var egressVerifier *runner.Verifier
	if path := strings.TrimSpace(cfg.RunnerPublicKeyPath); path != "" {
		var err error
		egressVerifier, err = runner.LoadVerifier(path)
		if err != nil {
			return nil, fmt.Errorf("load Sandbox egress capability verifier: %w", err)
		}
	}
	p := &EgressProxy{
		policy:              policy,
		adminToken:          strings.TrimSpace(cfg.AdminToken),
		trafficProxyAddress: trafficProxyAddress,
		protected:           protected,
		registrations:       make(map[netip.Addr]egressRegistration),
		socksConnections:    make(map[net.Conn]socksConnection),
		activeRequests:      make(map[uint64]egressRequest),
		denied:              make(map[string]struct{}),
		deniedCount:         make(map[int64]int),
		egressVerifier:      egressVerifier,
		usedCapabilities:    make(map[string]int64),
		resolver: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
		dialer: &net.Dialer{},
	}
	if _, err := rand.Read(p.tokenKey[:]); err != nil {
		return nil, fmt.Errorf("initialize sandbox egress request signer: %w", err)
	}
	return p, nil
}

// parseTrafficProxyURL accepts only the fixed, deployment-owned capture proxy.
// The Runner never controls this endpoint, so it cannot route around egress or
// choose a control-plane destination through a Proxy header.
func parseTrafficProxyURL(raw string) (*url.URL, string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil || u.Scheme != "http" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, "", errors.New("sandbox egress traffic proxy must be an HTTP URL with a host")
	}
	port := u.Port()
	if port == "" {
		port = "80"
	}
	if _, err := strconv.Atoi(port); err != nil {
		return nil, "", errors.New("sandbox egress traffic proxy port is invalid")
	}
	return u, net.JoinHostPort(u.Hostname(), port), nil
}

// Serve keeps Runner traffic, administrator controls, and signed proxy traffic on separate listeners.
func (p *EgressProxy) Serve(ctx context.Context, cfg EgressProxyConfig) error {
	if p == nil {
		return errors.New("sandbox egress proxy is unavailable")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	data, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen sandbox egress data plane: %w", err)
	}
	defer data.Close()
	admin, err := net.Listen("tcp", cfg.AdminAddr)
	if err != nil {
		return fmt.Errorf("listen sandbox egress admin plane: %w", err)
	}
	defer admin.Close()
	upstream, err := net.Listen("tcp", cfg.UpstreamAddr)
	if err != nil {
		return fmt.Errorf("listen sandbox egress upstream proxy: %w", err)
	}
	defer upstream.Close()
	if cfg.AdminTLS != nil {
		admin = tls.NewListener(admin, cfg.AdminTLS)
	}
	dataServer := &http.Server{Handler: p.DataHandler(), ReadHeaderTimeout: 10 * time.Second}
	adminServer := &http.Server{Handler: p.AdminHandler(), ReadHeaderTimeout: 10 * time.Second}
	upstreamServer := &http.Server{Handler: p.UpstreamHandler(), ReadHeaderTimeout: 10 * time.Second}
	errCh := make(chan error, 4)
	if cfg.SocksAddr != "" {
		socks, err := net.Listen("tcp", cfg.SocksAddr)
		if err != nil {
			return fmt.Errorf("listen sandbox egress SOCKS data plane: %w", err)
		}
		defer socks.Close()
		go func() { errCh <- p.serveSOCKS(ctx, socks) }()
	}
	go func() { errCh <- dataServer.Serve(data) }()
	go func() { errCh <- adminServer.Serve(admin) }()
	go func() { errCh <- upstreamServer.Serve(upstream) }()
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = dataServer.Shutdown(shutdownCtx)
		_ = adminServer.Shutdown(shutdownCtx)
		_ = upstreamServer.Shutdown(shutdownCtx)
		return nil
	case err := <-errCh:
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = dataServer.Shutdown(shutdownCtx)
		_ = adminServer.Shutdown(shutdownCtx)
		_ = upstreamServer.Shutdown(shutdownCtx)
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func (p *EgressProxy) DataHandler() http.Handler { return http.HandlerFunc(p.serveData) }

func (p *EgressProxy) AdminHandler() http.Handler { return http.HandlerFunc(p.serveAdmin) }

func (p *EgressProxy) UpstreamHandler() http.Handler { return http.HandlerFunc(p.serveUpstream) }

func (p *EgressProxy) signProxyToken(claims sandboxProxyTokenClaims) (string, error) {
	claims.Expires = time.Now().Add(egressProxyTokenLifetime).Unix()
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("encode sandbox egress request authorization: %w", err)
	}
	mac := hmac.New(sha256.New, p.tokenKey[:])
	if _, err := mac.Write(payload); err != nil {
		return "", fmt.Errorf("sign sandbox egress request authorization: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

func (p *EgressProxy) verifyProxyToken(token string) (sandboxProxyTokenClaims, error) {
	claims, err := p.decodeProxyToken(token)
	if err != nil {
		return sandboxProxyTokenClaims{}, err
	}
	if claims.Expires < time.Now().Unix() {
		return sandboxProxyTokenClaims{}, errors.New("proxy authorization is expired or invalid")
	}
	return claims, nil
}

// verifyProxyHoneypotReportToken permits detection-enabled traffic to report a
// response or check its current URL path after the dial capability expires. It
// cannot authorize a new destination dial.
func (p *EgressProxy) verifyProxyHoneypotReportToken(token string) (sandboxProxyTokenClaims, error) {
	claims, err := p.decodeProxyToken(token)
	if err != nil {
		return sandboxProxyTokenClaims{}, err
	}
	if !claims.DetectHoneypot {
		return sandboxProxyTokenClaims{}, errors.New("proxy authorization cannot report honeypot detections")
	}
	return claims, nil
}

func (p *EgressProxy) decodeProxyToken(token string) (sandboxProxyTokenClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return sandboxProxyTokenClaims{}, errors.New("proxy authorization is invalid")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return sandboxProxyTokenClaims{}, errors.New("proxy authorization is invalid")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return sandboxProxyTokenClaims{}, errors.New("proxy authorization is invalid")
	}
	mac := hmac.New(sha256.New, p.tokenKey[:])
	if _, err := mac.Write(payload); err != nil {
		return sandboxProxyTokenClaims{}, fmt.Errorf("verify sandbox egress request authorization: %w", err)
	}
	if !hmac.Equal(signature, mac.Sum(nil)) {
		return sandboxProxyTokenClaims{}, errors.New("proxy authorization is invalid")
	}
	var claims sandboxProxyTokenClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return sandboxProxyTokenClaims{}, errors.New("proxy authorization is invalid")
	}
	if claims.TaskID <= 0 || claims.RunnerIP == "" || claims.Generation == 0 || claims.Host == "" || claims.Port < 1 || claims.Port > 65535 || (claims.Scheme != "http" && claims.Scheme != "https") || claims.Method == "" || claims.Expires <= 0 || claims.Expires > time.Now().Add(egressProxyTokenLifetime).Unix() {
		return sandboxProxyTokenClaims{}, errors.New("proxy authorization is expired or invalid")
	}
	return claims, nil
}

func sandboxProxyAuthorization(token string) string {
	credentials := base64.StdEncoding.EncodeToString([]byte("artex-sandbox:" + token))
	return "Basic " + credentials
}

func sandboxProxyTokenFromAuthorization(header string) (string, bool) {
	const prefix = "Basic "
	if !strings.HasPrefix(header, prefix) {
		return "", false
	}
	credentials, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(header, prefix))
	if err != nil {
		return "", false
	}
	username, password, ok := strings.Cut(string(credentials), ":")
	return password, ok && username == "artex-sandbox" && password != ""
}

func (p *EgressProxy) serveAdmin(w http.ResponseWriter, r *http.Request) {
	if !p.authorizedAdmin(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/v1/health" {
		ctx, cancel := context.WithTimeout(r.Context(), egressPolicyTimeout)
		defer cancel()
		if err := p.policy.Ready(ctx); err != nil {
			http.Error(w, "policy unavailable", http.StatusServiceUnavailable)
			return
		}
		writeEgressJSON(w, http.StatusOK, map[string]bool{"ready": true})
		return
	}
	if r.Method == http.MethodPost && r.URL.Path == "/v1/networks/verify" {
		r.Body = http.MaxBytesReader(w, r.Body, maxEgressAdminRequestBytes)
		var request struct {
			Subnet string `json:"subnet"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			http.Error(w, "network verification is invalid", http.StatusBadRequest)
			return
		}
		prefix, err := netip.ParsePrefix(strings.TrimSpace(request.Subnet))
		if err != nil || prefix.Addr().Is4In6() {
			http.Error(w, "network subnet is invalid", http.StatusBadRequest)
			return
		}
		if p.protectedNetwork(prefix) {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.Error(w, "network subnet is not covered by a protected CIDR", http.StatusForbidden)
		return
	}
	if r.Method == http.MethodPost && r.URL.Path == "/v1/networks/authorize" {
		r.Body = http.MaxBytesReader(w, r.Body, maxEgressAdminRequestBytes)
		var request EgressNetworkPoolRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request.TaskID <= 0 {
			http.Error(w, "task network pool request is invalid", http.StatusBadRequest)
			return
		}
		prefix, err := netip.ParsePrefix(strings.TrimSpace(request.Subnet))
		if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() || !p.protectedNetwork(prefix) {
			http.Error(w, "task network pool is invalid or unprotected", http.StatusBadRequest)
			return
		}
		policy, ok := p.policy.(egressNetworkPolicyAuthorizer)
		if !ok {
			http.Error(w, "task network pool policy is unavailable", http.StatusServiceUnavailable)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), egressPolicyTimeout)
		defer cancel()
		decision, err := policy.AuthorizeNetworkPool(ctx, request)
		if err != nil {
			http.Error(w, "task network pool policy is unavailable", http.StatusServiceUnavailable)
			return
		}
		if !decision.Allowed {
			http.Error(w, "task network pool overlaps task target scope", http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method == http.MethodDelete && r.URL.Path == "/v1/registrations" {
		supervisor := strings.TrimSpace(r.URL.Query().Get("supervisor"))
		if supervisor == "" {
			http.Error(w, "supervisor is required", http.StatusBadRequest)
			return
		}
		p.clearSupervisor(supervisor)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/v1/registrations/") {
		http.NotFound(w, r)
		return
	}
	taskID, err := strconv.ParseInt(strings.TrimPrefix(r.URL.Path, "/v1/registrations/"), 10, 64)
	if err != nil || taskID <= 0 {
		http.Error(w, "task id is invalid", http.StatusBadRequest)
		return
	}
	switch r.Method {
	case http.MethodPut, http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, maxEgressAdminRequestBytes)
		var request struct {
			RunnerIP   string `json:"runner_ip"`
			Supervisor string `json:"supervisor"`
			Action     string `json:"action"`
			HoldID     string `json:"hold_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			http.Error(w, "registration is invalid", http.StatusBadRequest)
			return
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(request.RunnerIP))
		if err != nil || !ip.IsValid() || ip.IsLoopback() || ip.IsUnspecified() {
			http.Error(w, "runner IP is invalid", http.StatusBadRequest)
			return
		}
		if strings.TrimSpace(request.Supervisor) == "" {
			http.Error(w, "supervisor is required", http.StatusBadRequest)
			return
		}
		// 独立使用 POST，避免旧网关忽略冻结字段后按普通登记放行。
		if r.Method == http.MethodPost {
			if (request.Action != "suspend" && request.Action != "resume") || strings.TrimSpace(request.HoldID) == "" || len(request.HoldID) > 128 {
				http.Error(w, "invalid registration transition", http.StatusBadRequest)
				return
			}
		} else if request.Action != "" || request.HoldID != "" {
			http.Error(w, "invalid registration", http.StatusBadRequest)
			return
		}
		ip = ip.Unmap()
		registration := egressRegistration{taskID: taskID, supervisor: strings.TrimSpace(request.Supervisor)}
		p.mu.Lock()
		conflict := false
		for registeredIP, existing := range p.registrations {
			sameOwner := existing.taskID == registration.taskID && existing.supervisor == registration.supervisor
			if (registeredIP == ip && !sameOwner) || (registeredIP != ip && sameOwner) {
				conflict = true
				break
			}
			if registeredIP == ip && sameOwner {
				registration = existing
			}
		}
		if conflict || (request.Action == "" && registration.holdID != "") ||
			(request.Action == "resume" && registration.holdID != request.HoldID) {
			p.mu.Unlock()
			http.Error(w, "sandbox registration conflicts with an existing runner", http.StatusConflict)
			return
		}
		var pending []<-chan struct{}
		if request.Action == "suspend" {
			registration.holdID = request.HoldID
			pending = p.cancelTaskConnectionsLocked(taskID, registration.supervisor)
		} else if request.Action == "resume" {
			if len(p.cancelTaskConnectionsLocked(taskID, registration.supervisor)) != 0 {
				p.mu.Unlock()
				http.Error(w, "task egress connections have not closed", http.StatusConflict)
				return
			}
			registration.holdID = ""
		}
		if registration.generation == 0 || request.Action != "" {
			p.nextGeneration++
			registration.generation = p.nextGeneration
		}
		p.registrations[ip] = registration
		p.mu.Unlock()
		if len(pending) != 0 {
			ctx, cancel := context.WithTimeout(r.Context(), egressConnectionDrainTimeout)
			defer cancel()
			if err := waitTaskConnections(ctx, pending); err != nil {
				http.Error(w, "task egress connections did not close", http.StatusServiceUnavailable)
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
	case http.MethodDelete:
		supervisor := strings.TrimSpace(r.URL.Query().Get("supervisor"))
		if supervisor == "" {
			http.Error(w, "supervisor is required", http.StatusBadRequest)
			return
		}
		if values, requested := r.URL.Query()["close_active"]; requested {
			if len(values) != 1 || values[0] != "true" {
				http.Error(w, "close_active must be true", http.StatusBadRequest)
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), egressConnectionDrainTimeout)
			defer cancel()
			if err := p.unregisterAndCloseTask(ctx, taskID, supervisor); err != nil {
				http.Error(w, "task egress connections did not close", http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		p.removeTask(taskID, supervisor)
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}

func (p *EgressProxy) protectedNetwork(prefix netip.Prefix) bool {
	prefix = prefix.Masked()
	for _, protected := range p.protected {
		if protected.Addr().BitLen() == prefix.Addr().BitLen() && protected.Bits() <= prefix.Bits() && protected.Contains(prefix.Addr()) {
			return true
		}
	}
	return false
}

func (p *EgressProxy) authorizedAdmin(r *http.Request) bool {
	if p == nil {
		return false
	}
	const prefix = "Bearer "
	value := strings.TrimPrefix(r.Header.Get("Authorization"), prefix)
	if !strings.HasPrefix(r.Header.Get("Authorization"), prefix) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(value), []byte(p.adminToken)) == 1
}

func (p *EgressProxy) clearSupervisor(supervisor string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, connection := range p.socksConnections {
		if connection.registration.supervisor == supervisor {
			connection.cancel()
		}
	}
	for _, request := range p.activeRequests {
		if request.registration.supervisor == supervisor {
			request.cancel()
		}
	}
	for ip, registration := range p.registrations {
		if registration.supervisor == supervisor {
			delete(p.registrations, ip)
		}
	}
}

func (p *EgressProxy) removeTask(taskID int64, supervisor string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, connection := range p.socksConnections {
		if !connection.established && connection.registration.taskID == taskID && connection.registration.supervisor == supervisor {
			connection.cancel()
		}
	}
	for _, request := range p.activeRequests {
		if !request.established && request.registration.taskID == taskID && request.registration.supervisor == supervisor {
			request.cancel()
		}
	}
	p.removeTaskRegistrationLocked(taskID, supervisor)
}

func (p *EgressProxy) unregisterAndCloseTask(ctx context.Context, taskID int64, supervisor string) error {
	if taskID <= 0 || strings.TrimSpace(supervisor) == "" {
		return errors.New("sandbox egress task identity is invalid")
	}
	p.mu.Lock()
	pending := p.cancelTaskConnectionsLocked(taskID, supervisor)
	p.removeTaskRegistrationLocked(taskID, supervisor)
	p.mu.Unlock()
	return waitTaskConnections(ctx, pending)
}

func (p *EgressProxy) cancelTaskConnectionsLocked(taskID int64, supervisor string) []<-chan struct{} {
	var pending []<-chan struct{}
	for _, connection := range p.socksConnections {
		if connection.registration.taskID == taskID && connection.registration.supervisor == supervisor {
			connection.cancel()
			pending = append(pending, connection.done)
		}
	}
	for _, request := range p.activeRequests {
		if request.registration.taskID == taskID && request.registration.supervisor == supervisor {
			request.cancel()
			pending = append(pending, request.done)
		}
	}
	return pending
}

func waitTaskConnections(ctx context.Context, pending []<-chan struct{}) error {
	for _, done := range pending {
		select {
		case <-done:
		case <-ctx.Done():
			return fmt.Errorf("wait for sandbox task egress connections: %w", ctx.Err())
		}
	}
	return nil
}

func (p *EgressProxy) removeTaskRegistrationLocked(taskID int64, supervisor string) {
	for ip, registration := range p.registrations {
		if registration.taskID == taskID && registration.supervisor == supervisor {
			delete(p.registrations, ip)
		}
	}
	p.deniedMu.Lock()
	prefix := strconv.FormatInt(taskID, 10) + ":"
	for key := range p.denied {
		if strings.HasPrefix(key, prefix) {
			delete(p.denied, key)
		}
	}
	delete(p.deniedCount, taskID)
	p.deniedMu.Unlock()
}

var (
	errDestinationUnresolved = errors.New("destination name could not be resolved")
	errDestinationProtected  = errors.New("destination is protected")
)

// Never expose resolver or policy error text to a Runner. A gateway response
// must also remain distinguishable from a response sent by the destination.
func writeDestinationFailure(w http.ResponseWriter, err error, code string) {
	w.Header().Set(runner.EgressSyntheticHeader, runner.EgressSyntheticDenied)
	reason := code
	switch {
	case errors.Is(err, errDestinationUnresolved):
		reason = runner.EgressReasonDestinationUnresolved
		if runner.ValidEgressSyntheticReason(reason) {
			w.Header().Set(runner.EgressSyntheticReasonHeader, reason)
		}
		http.Error(w, "sandbox egress: destination name could not be resolved (DNS)", http.StatusBadGateway)
		return
	case errors.Is(err, errDestinationProtected):
		reason = runner.EgressReasonDestinationProtected
	}
	if runner.ValidEgressSyntheticReason(reason) {
		w.Header().Set(runner.EgressSyntheticReasonHeader, reason)
	}
	http.Error(w, "sandbox egress denied", http.StatusForbidden)
}

func (p *EgressProxy) serveData(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(runner.EgressSyntheticHeader, runner.EgressSyntheticDenied)
	ip, registration, err := p.registrationForRemote(r.RemoteAddr)
	if err != nil {
		http.Error(w, "sandbox egress source is not registered", http.StatusForbidden)
		return
	}
	ctx, release, markEstablished, ok := p.trackRegisteredRequest(r.Context(), ip, registration.taskID, registration.generation)
	if !ok {
		http.Error(w, "sandbox egress source is not registered", http.StatusForbidden)
		return
	}
	defer release()
	r = r.WithContext(ctx)
	taskID := registration.taskID
	host, port, scheme, err := egressDestination(r)
	if err != nil {
		http.Error(w, "sandbox egress destination is invalid", http.StatusBadRequest)
		return
	}
	connectOnlyValues := r.Header.Values(runner.TCPConnectOnlyHeader)
	r.Header.Del(runner.TCPConnectOnlyHeader)
	connectOnly := len(connectOnlyValues) == 1 && connectOnlyValues[0] == "1"
	if len(connectOnlyValues) > 0 && (!connectOnly || r.Method != http.MethodConnect) {
		http.Error(w, "sandbox TCP connect-only request is invalid", http.StatusBadRequest)
		return
	}
	if r.Method != http.MethodConnect && scheme == "https" {
		http.Error(w, "HTTPS proxy requests must use CONNECT", http.StatusBadRequest)
		return
	}
	intentID, err := p.egressIntentID(r, taskID, host, port, scheme)
	if err != nil {
		http.Error(w, "sandbox egress denied", http.StatusForbidden)
		return
	}
	if connectOnly && intentID <= 0 {
		http.Error(w, "sandbox TCP connect-only request requires an intent capability", http.StatusForbidden)
		return
	}
	targetPath := ""
	targetFingerprint := ""
	if r.Method != http.MethodConnect {
		targetPath = egressRequestTargetPath(r)
		targetFingerprint = egressRequestTargetFingerprint(r)
	}
	address, decision, err := p.checkEgressRequest(r.Context(), EgressPolicyRequest{
		TaskID: taskID, IntentID: intentID, Host: host, Port: port, Scheme: scheme,
		Method:     r.Method,
		TargetPath: targetPath, TargetFingerprint: targetFingerprint,
	})
	if err != nil {
		writeDestinationFailure(w, err, decision.Code)
		return
	}
	if connectOnly {
		p.serveTCPConnectOnly(w, r.Context(), address, port, markEstablished)
		return
	}
	if r.Method == http.MethodConnect {
		token, err := p.signProxyToken(sandboxProxyTokenClaims{TaskID: taskID, IntentID: intentID, RunnerIP: ip.String(), Generation: registration.generation, Host: host, Port: port, Scheme: scheme, Method: r.Method, ResolvedIP: address.String(), DetectHoneypot: decision.DetectHoneypot, TargetAsset: decision.TargetAsset})
		if err != nil {
			http.Error(w, "sandbox egress request could not be authorized", http.StatusInternalServerError)
			return
		}
		p.serveConnect(w, r, host, port, token, decision.DetectHoneypot, markEstablished)
		return
	}
	hostDetection, err := p.authorizeHTTPHostWithIntent(r.Context(), taskID, intentID, r, host, port, scheme)
	if err != nil {
		http.Error(w, "sandbox egress denied", http.StatusForbidden)
		return
	}
	httpHost := strings.TrimSpace(r.Host)
	if httpHost == "" {
		httpHost = r.URL.Host
	}
	requestURL := cloneURL(r.URL)
	requestURL.Scheme = scheme
	if !markEstablished() {
		http.Error(w, "sandbox egress registration was revoked", http.StatusForbidden)
		return
	}
	token, err := p.signProxyToken(sandboxProxyTokenClaims{TaskID: taskID, IntentID: intentID, RunnerIP: ip.String(), Generation: registration.generation, Host: host, Port: port, Scheme: scheme, Method: r.Method, ResolvedIP: address.String(), HTTPHost: httpHost, DetectHoneypot: decision.DetectHoneypot || hostDetection, TargetAsset: decision.TargetAsset})
	if err != nil {
		http.Error(w, "sandbox egress request could not be authorized", http.StatusInternalServerError)
		return
	}
	p.serveHTTP(w, r, token, decision.DetectHoneypot || hostDetection)
}

func (p *EgressProxy) serveTCPConnectOnly(w http.ResponseWriter, ctx context.Context, address netip.Addr, port int, markEstablished func() bool) {
	upstream, err := p.dialer.DialContext(ctx, "tcp", net.JoinHostPort(address.String(), strconv.Itoa(port)))
	if err != nil {
		connectStatus := "unknown"
		statusCode := http.StatusBadGateway
		switch {
		case errors.Is(err, syscall.ECONNREFUSED):
			connectStatus = "closed"
		case errors.Is(err, context.DeadlineExceeded):
			connectStatus = "timeout"
			statusCode = http.StatusGatewayTimeout
		default:
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				connectStatus = "timeout"
				statusCode = http.StatusGatewayTimeout
			}
		}
		w.Header().Set(runner.TCPConnectStatusHeader, connectStatus)
		http.Error(w, "sandbox TCP connect-only probe failed", statusCode)
		return
	}
	defer upstream.Close()
	if !markEstablished() {
		http.Error(w, "sandbox egress registration was revoked", http.StatusForbidden)
		return
	}
	w.Header().Del(runner.EgressSyntheticHeader)
	w.WriteHeader(http.StatusOK)
}

func (p *EgressProxy) taskForRemote(remote string) (int64, error) {
	_, registration, err := p.registrationForRemote(remote)
	return registration.taskID, err
}

func (p *EgressProxy) registrationForRemote(remote string) (netip.Addr, egressRegistration, error) {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return netip.Addr{}, egressRegistration{}, err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, egressRegistration{}, err
	}
	p.mu.RLock()
	registration, ok := p.registrations[ip.Unmap()]
	p.mu.RUnlock()
	if !ok || registration.taskID <= 0 || registration.holdID != "" {
		return netip.Addr{}, egressRegistration{}, errors.New("unregistered sandbox source")
	}
	return ip.Unmap(), registration, nil
}

func (p *EgressProxy) trackRegisteredRequest(parent context.Context, ip netip.Addr, taskID int64, generation uint64) (context.Context, func(), func() bool, bool) {
	ctx, cancel := context.WithCancel(parent)
	p.mu.Lock()
	registration, registered := p.registrations[ip.Unmap()]
	if !registered || registration.holdID != "" || registration.taskID != taskID || registration.generation != generation {
		p.mu.Unlock()
		cancel()
		return nil, nil, nil, false
	}
	p.nextRequest++
	requestID := p.nextRequest
	p.activeRequests[requestID] = egressRequest{registration: registration, cancel: cancel, done: make(chan struct{})}
	p.mu.Unlock()
	release := func() {
		cancel()
		p.mu.Lock()
		if request, active := p.activeRequests[requestID]; active {
			delete(p.activeRequests, requestID)
			close(request.done)
		}
		p.mu.Unlock()
	}
	markEstablished := func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		request, active := p.activeRequests[requestID]
		current, registered := p.registrations[ip.Unmap()]
		if !active || !registered || request.registration != registration || current != registration {
			return false
		}
		request.established = true
		p.activeRequests[requestID] = request
		return true
	}
	return ctx, release, markEstablished, true
}

func egressDestination(r *http.Request) (host string, port int, scheme string, err error) {
	if r.Method == http.MethodConnect {
		host, port, err = splitEgressHostPort(r.Host, 443)
		return host, port, "https", err
	}
	if r.URL == nil || (r.URL.Scheme != "http" && r.URL.Scheme != "https") || r.URL.Host == "" {
		return "", 0, "", errors.New("absolute http proxy URL is required")
	}
	defaultPort := 80
	if r.URL.Scheme == "https" {
		defaultPort = 443
	}
	host, port, err = splitEgressHostPort(r.URL.Host, defaultPort)
	return host, port, r.URL.Scheme, err
}

// egressIntentID accepts an intent only when it arrives in a control-plane
// signed, destination-bound capability. The header is removed even on denial so
// it can never escape through the recording proxy.
func (p *EgressProxy) egressIntentID(r *http.Request, taskID int64, host string, port int, scheme string) (int64, error) {
	if r == nil {
		return 0, errors.New("egress request is unavailable")
	}
	raw := strings.TrimSpace(r.Header.Get(runner.EgressCapabilityHeader))
	r.Header.Del(runner.EgressCapabilityHeader)
	if raw == "" {
		return 0, nil
	}
	if p == nil || p.egressVerifier == nil {
		return 0, errors.New("egress capability verifier is unavailable")
	}
	request, err := runner.NewEgressRequest(host, port, scheme)
	if err != nil {
		return 0, err
	}
	claim, err := p.egressVerifier.VerifyEgress(raw, request)
	if err != nil || claim.TaskID != taskID {
		return 0, errors.New("egress capability is invalid")
	}
	if !p.consumeEgressCapability(claim) {
		return 0, errors.New("egress capability was already used")
	}
	return claim.IntentID, nil
}

func (p *EgressProxy) consumeEgressCapability(claim runner.Capability) bool {
	if p == nil || claim.ID == "" || claim.ExpiresAt <= time.Now().UnixNano() {
		return false
	}
	now := time.Now().UnixNano()
	p.capabilityMu.Lock()
	defer p.capabilityMu.Unlock()
	for id, expiresAt := range p.usedCapabilities {
		if expiresAt <= now {
			delete(p.usedCapabilities, id)
		}
	}
	if _, used := p.usedCapabilities[claim.ID]; used {
		return false
	}
	p.usedCapabilities[claim.ID] = claim.ExpiresAt
	return true
}

func splitEgressHostPort(value string, defaultPort int) (string, int, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", 0, errors.New("host is required")
	}
	if host, rawPort, err := net.SplitHostPort(value); err == nil {
		port, parseErr := strconv.Atoi(rawPort)
		if parseErr != nil || port < 1 || port > 65535 {
			return "", 0, errors.New("port is invalid")
		}
		normalized, _, normalizeErr := normalizeEgressHost(host)
		return normalized, port, normalizeErr
	}
	if strings.Count(value, ":") > 1 && !strings.HasPrefix(value, "[") {
		return "", 0, errors.New("IPv6 host must be bracketed")
	}
	host, _, err := normalizeEgressHost(value)
	return host, defaultPort, err
}

func normalizeEgressHost(value string) (string, int, error) {
	value = strings.Trim(strings.TrimSpace(strings.ToLower(value)), "[]")
	if value == "" || strings.ContainsAny(value, "/\\@") {
		return "", 0, errors.New("host is invalid")
	}
	if ip, err := netip.ParseAddr(value); err == nil {
		return ip.String(), 0, nil
	}
	if strings.HasSuffix(value, ".") {
		value = strings.TrimSuffix(value, ".")
	}
	if value == "" || strings.Contains(value, "..") {
		return "", 0, errors.New("host is invalid")
	}
	return value, 0, nil
}

func (p *EgressProxy) checkDestination(ctx context.Context, taskID int64, host string, port int, scheme string) (netip.Addr, error) {
	address, _, err := p.checkDestinationWithPolicy(ctx, taskID, host, port, scheme)
	return address, err
}

func (p *EgressProxy) checkDestinationWithPolicy(ctx context.Context, taskID int64, host string, port int, scheme string) (netip.Addr, EgressPolicyResponse, error) {
	return p.checkDestinationWithIntentPolicy(ctx, taskID, 0, host, port, scheme, "", "")
}

func (p *EgressProxy) checkDestinationWithIntentPolicy(ctx context.Context, taskID, intentID int64, host string, port int, scheme, targetPath, targetFingerprint string) (netip.Addr, EgressPolicyResponse, error) {
	return p.checkEgressRequest(ctx, EgressPolicyRequest{
		TaskID: taskID, IntentID: intentID, Host: host, Port: port, Scheme: scheme,
		TargetPath: targetPath, TargetFingerprint: targetFingerprint,
	})
}

func (p *EgressProxy) checkEgressRequest(ctx context.Context, input EgressPolicyRequest) (netip.Addr, EgressPolicyResponse, error) {
	addresses, err := p.resolveAddresses(ctx, input.Host)
	if err != nil {
		if errors.Is(err, errDestinationUnresolved) {
			p.reportHardDeny(input.TaskID, input.IntentID, "destination_unresolved", "", input.Host, input.Port, "")
		}
		return netip.Addr{}, EgressPolicyResponse{}, err
	}
	var pinnedAddress netip.Addr
	for _, address := range addresses {
		if p.protectedAddress(address) {
			p.reportHardDeny(input.TaskID, input.IntentID, "protected_destination", "", input.Host, input.Port, "")
			return netip.Addr{}, EgressPolicyResponse{}, errDestinationProtected
		}
		if !pinnedAddress.IsValid() {
			pinnedAddress = address.Unmap()
		}
	}
	if !pinnedAddress.IsValid() {
		p.reportHardDeny(input.TaskID, input.IntentID, "destination_unresolved", "", input.Host, input.Port, "")
		return netip.Addr{}, EgressPolicyResponse{}, errDestinationUnresolved
	}
	input.ResolvedIP = pinnedAddress.String()
	policyCtx, cancel := context.WithTimeout(ctx, egressPolicyTimeout)
	defer cancel()
	decision, err := p.policy.Authorize(policyCtx, input)
	if err != nil {
		return netip.Addr{}, EgressPolicyResponse{}, err
	}
	if !decision.Allowed {
		return netip.Addr{}, decision, errors.New("destination is outside task authorization")
	}
	return pinnedAddress, decision, nil
}

func (p *EgressProxy) authorizeHTTPHost(ctx context.Context, taskID int64, r *http.Request, targetHost string, targetPort int, scheme string) (bool, error) {
	return p.authorizeHTTPHostWithIntent(ctx, taskID, 0, r, targetHost, targetPort, scheme)
}

func (p *EgressProxy) authorizeHTTPHostWithIntent(ctx context.Context, taskID, intentID int64, r *http.Request, targetHost string, targetPort int, scheme string) (bool, error) {
	requestHost := strings.TrimSpace(r.Host)
	if requestHost == "" {
		requestHost = r.URL.Host
	}
	host, port, err := splitEgressHostPort(requestHost, targetPort)
	if err != nil {
		return false, errors.New("HTTP Host authority is invalid")
	}
	if host == targetHost && port == targetPort {
		return false, nil
	}
	policyCtx, cancel := context.WithTimeout(ctx, egressPolicyTimeout)
	defer cancel()
	decision, err := p.policy.Authorize(policyCtx, EgressPolicyRequest{
		TaskID: taskID, IntentID: intentID, Host: host, Port: port, Scheme: scheme,
		Method:     r.Method,
		TargetPath: egressRequestTargetPath(r), TargetFingerprint: egressRequestTargetFingerprint(r),
	})
	if err != nil {
		return false, err
	}
	if !decision.Allowed {
		return false, errors.New("HTTP Host is outside task authorization")
	}
	return decision.DetectHoneypot, nil
}

func egressRequestTargetPath(r *http.Request) string {
	if r == nil || r.URL == nil {
		return ""
	}
	path := r.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	return db.SanitizeEgressTargetPath(path)
}

func egressRequestTargetFingerprint(r *http.Request) string {
	if r == nil || r.URL == nil {
		return ""
	}
	return db.EgressTargetFingerprint(r.URL.RequestURI())
}

func (p *EgressProxy) reportHardDeny(taskID, intentID int64, category, ruleID, host string, port int, targetPath string) {
	if p == nil || taskID <= 0 || category == "" || host == "" || port < 1 || port > 65535 {
		return
	}
	key := strconv.FormatInt(taskID, 10) + ":" + category + ":" + ruleID + ":" + net.JoinHostPort(host, strconv.Itoa(port)) + ":" + targetPath
	p.deniedMu.Lock()
	_, exists := p.denied[key]
	if category != "honeypot_rule" && exists {
		p.deniedMu.Unlock()
		return
	}
	if p.deniedCount[taskID] >= maxEgressDenyReportsPerTask {
		p.deniedMu.Unlock()
		return
	}
	if category != "honeypot_rule" {
		p.denied[key] = struct{}{}
	}
	p.deniedCount[taskID]++
	p.deniedMu.Unlock()
	reporter, ok := p.policy.(egressPolicyDenyReporter)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), egressPolicyTimeout)
	defer cancel()
	if err := reporter.ReportDenied(ctx, EgressDenyReport{TaskID: taskID, IntentID: intentID, Category: category, RuleID: ruleID, Host: host, Port: port, TargetPath: targetPath}); err != nil {
		// Network enforcement already occurred; retry would only let a malicious
		// Runner amplify control-plane writes when its target is consistently denied.
		log.Printf("[sandbox-egress] task %d 记录出口拒绝事件失败，分类 %s：%v", taskID, category, err)
		return
	}
}

func (p *EgressProxy) resolveAddresses(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	addresses, err := p.resolver(ctx, host)
	if err != nil || len(addresses) == 0 {
		if errors.Is(ctx.Err(), context.Canceled) {
			return nil, ctx.Err()
		}
		return nil, errDestinationUnresolved
	}
	return addresses, nil
}

func (p *EgressProxy) protectedAddress(address netip.Addr) bool {
	address = address.Unmap()
	if !address.IsValid() || address.IsLoopback() || address.IsUnspecified() || address.IsMulticast() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() {
		return true
	}
	for _, prefix := range p.protected {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func (p *EgressProxy) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, rawPort, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(rawPort)
	if err != nil || port < 1 || port > 65535 {
		return nil, errors.New("destination port is invalid")
	}
	addresses, err := p.resolveAddresses(ctx, host)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, candidate := range addresses {
		if p.protectedAddress(candidate) {
			return nil, errors.New("destination is protected")
		}
		conn, err := p.dialer.DialContext(ctx, network, net.JoinHostPort(candidate.String(), strconv.Itoa(port)))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("destination could not be reached")
}

func (p *EgressProxy) dialTrafficProxyContext(ctx context.Context, network, address string) (net.Conn, error) {
	if p == nil || network != "tcp" || address != p.trafficProxyAddress {
		return nil, errors.New("sandbox egress traffic proxy destination is invalid")
	}
	return p.dialer.DialContext(ctx, network, address)
}

func (p *EgressProxy) serveHTTP(w http.ResponseWriter, r *http.Request, token string, detectHoneypot bool) {
	request := r.Clone(r.Context())
	request.RequestURI = ""
	request.Host = r.Host
	if request.Host == "" {
		request.Host = r.URL.Host
	}
	runner.StripSandboxProxyHeaders(request.Header)
	runner.StripSandboxProxyHeaders(request.Trailer)
	// The Runner controls the original request headers, so only egress may mark a
	// flow for honeypot correlation after policy authorization.
	request.Header.Del(sandboxHoneypotHeader)
	request.Header.Del(honeypotrules.ProxyRuleBlockingHeader)
	if detectHoneypot {
		request.Header.Set(sandboxHoneypotHeader, "enabled")
	}
	request.Header.Set("Proxy-Authorization", sandboxProxyAuthorization(token))
	upstream, err := p.dialTrafficProxyContext(r.Context(), "tcp", p.trafficProxyAddress)
	if err != nil {
		http.Error(w, "sandbox egress request failed", http.StatusBadGateway)
		return
	}
	stopClose := context.AfterFunc(r.Context(), func() { _ = upstream.Close() })
	defer func() {
		stopClose()
		_ = upstream.Close()
	}()
	targetURL := request.URL.Scheme + "://" + request.URL.Host + request.URL.RequestURI()
	rewriter := &absoluteRequestLineWriter{
		writer: upstream,
		line:   []byte(fmt.Sprintf("%s %s HTTP/1.1\r\n", request.Method, targetURL)),
	}
	if err := request.Write(rewriter); err != nil {
		http.Error(w, "sandbox egress request failed", http.StatusBadGateway)
		return
	}
	if !rewriter.wroteLine {
		http.Error(w, "sandbox egress request failed", http.StatusBadGateway)
		return
	}
	reader := bufio.NewReader(upstream)
	var response *http.Response
	for {
		response, err = http.ReadResponse(reader, request)
		if err != nil {
			http.Error(w, "sandbox egress request failed", http.StatusBadGateway)
			return
		}
		if response.StatusCode < 100 || response.StatusCode >= 200 || response.StatusCode == http.StatusSwitchingProtocols {
			break
		}
		response.Body.Close()
	}
	defer response.Body.Close()
	w.Header().Del(runner.EgressSyntheticHeader)
	for key, values := range response.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(response.StatusCode)
	_, _ = io.Copy(w, response.Body)
}

type absoluteRequestLineWriter struct {
	writer    io.Writer
	line      []byte
	prefix    []byte
	wroteLine bool
}

func (w *absoluteRequestLineWriter) Write(data []byte) (int, error) {
	if w.wroteLine {
		return w.writer.Write(data)
	}
	combined := append(w.prefix, data...)
	lineEnd := bytes.Index(combined, []byte("\r\n"))
	if lineEnd < 0 {
		w.prefix = combined
		return len(data), nil
	}
	if err := writeAll(w.writer, w.line); err != nil {
		return 0, err
	}
	if err := writeAll(w.writer, combined[lineEnd+2:]); err != nil {
		return 0, err
	}
	w.prefix = nil
	w.wroteLine = true
	return len(data), nil
}

func writeAll(writer io.Writer, data []byte) error {
	for len(data) > 0 {
		written, err := writer.Write(data)
		data = data[written:]
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func (p *EgressProxy) denyHoneypotRule(w http.ResponseWriter, taskID, intentID int64, host string, port int, targetPath string, rule honeypotrules.Rule) {
	p.reportHardDeny(taskID, intentID, "honeypot_rule", rule.ID, host, port, targetPath)
	http.Error(w, rule.Reason, http.StatusUnavailableForLegalReasons)
}

func (p *EgressProxy) serveConnect(w http.ResponseWriter, r *http.Request, host string, port int, token string, detectHoneypot bool, markEstablished func() bool) {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "sandbox egress does not support tunnels", http.StatusInternalServerError)
		return
	}
	upstream, err := p.dialTrafficProxyTunnel(r.Context(), net.JoinHostPort(host, strconv.Itoa(port)), token, detectHoneypot)
	if err != nil {
		http.Error(w, "sandbox egress tunnel failed", http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	if !markEstablished() {
		http.Error(w, "sandbox egress registration was revoked", http.StatusForbidden)
		return
	}
	client, buffered, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	stopOnCancel := context.AfterFunc(r.Context(), func() {
		_ = client.Close()
		_ = upstream.Close()
	})
	defer stopOnCancel()
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	if buffered.Reader.Buffered() > 0 {
		if _, err := io.CopyN(upstream, buffered, int64(buffered.Reader.Buffered())); err != nil {
			return
		}
	}
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(upstream, client)
		close(done)
	}()
	_, _ = io.Copy(client, upstream)
	<-done
}

type bufferedEgressConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedEgressConn) Read(data []byte) (int, error) {
	return c.reader.Read(data)
}

func (p *EgressProxy) dialTrafficProxyTunnel(ctx context.Context, target, token string, detectHoneypot bool) (net.Conn, error) {
	upstream, err := p.dialTrafficProxyContext(ctx, "tcp", p.trafficProxyAddress)
	if err != nil {
		return nil, err
	}
	request := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: target}, Host: target, Header: make(http.Header)}
	request.Header.Set("Proxy-Authorization", sandboxProxyAuthorization(token))
	if detectHoneypot {
		request.Header.Set(sandboxHoneypotHeader, "enabled")
	}
	if err := request.Write(upstream); err != nil {
		upstream.Close()
		return nil, err
	}
	reader := bufio.NewReader(upstream)
	response, err := http.ReadResponse(reader, request)
	if err != nil {
		upstream.Close()
		return nil, err
	}
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		response.Body.Close()
		upstream.Close()
		return nil, fmt.Errorf("sandbox traffic proxy tunnel failed: status %d", response.StatusCode)
	}
	response.Body.Close()
	return &bufferedEgressConn{Conn: upstream, reader: reader}, nil
}

func (p *EgressProxy) serveUpstream(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(runner.EgressSyntheticHeader, runner.EgressSyntheticDenied)
	token, ok := sandboxProxyTokenFromAuthorization(r.Header.Get("Proxy-Authorization"))
	if !ok {
		w.Header().Set("Proxy-Authenticate", `Basic realm="sandbox-egress"`)
		http.Error(w, "sandbox egress authorization is required", http.StatusProxyAuthRequired)
		return
	}
	var claims sandboxProxyTokenClaims
	var err error
	if isSandboxHoneypotRuleReportRequest(r) {
		claims, err = p.verifyProxyEgressRuleReportToken(token)
	} else if isSandboxHoneypotPathCheckRequest(r) {
		claims, err = p.verifyProxyHoneypotReportToken(token)
	} else if isSandboxHoneypotReportRequest(r) {
		claims, err = p.verifyProxyHoneypotReportToken(token)
	} else {
		claims, err = p.verifyProxyToken(token)
	}
	if err != nil {
		http.Error(w, "sandbox egress authorization is invalid", http.StatusForbidden)
		return
	}
	ip, err := netip.ParseAddr(claims.RunnerIP)
	if err != nil {
		http.Error(w, "sandbox egress authorization is invalid", http.StatusForbidden)
		return
	}
	ctx, release, markEstablished, registered := p.trackRegisteredRequest(r.Context(), ip, claims.TaskID, claims.Generation)
	if !registered {
		http.Error(w, "sandbox egress authorization is revoked", http.StatusForbidden)
		return
	}
	defer release()
	r = r.WithContext(ctx)
	if isSandboxHoneypotRuleReportRequest(r) {
		p.serveAuthorizedEgressRuleReport(w, r, claims)
		return
	}
	if isSandboxHoneypotPathCheckRequest(r) {
		p.serveAuthorizedHoneypotPathCheck(w, r, claims)
		return
	}
	if isSandboxHoneypotReportRequest(r) {
		p.serveAuthorizedHoneypotReport(w, r, claims)
		return
	}
	if r.Method == http.MethodConnect {
		p.serveAuthorizedConnect(w, r, claims, markEstablished)
		return
	}
	p.serveAuthorizedHTTP(w, r, claims, markEstablished)
}

func isSandboxHoneypotReportRequest(r *http.Request) bool {
	return r != nil && r.Method == http.MethodPost && r.URL != nil &&
		r.URL.Hostname() == sandboxHoneypotReportHost && r.URL.Path == sandboxHoneypotReportPath && r.URL.RawQuery == ""
}

func isSandboxHoneypotPathCheckRequest(r *http.Request) bool {
	return r != nil && r.Method == http.MethodPost && r.URL != nil &&
		r.URL.Hostname() == sandboxHoneypotReportHost && r.URL.Path == sandboxHoneypotPathCheckPath && r.URL.RawQuery == ""
}

func isSandboxHoneypotRuleReportRequest(r *http.Request) bool {
	return r != nil && r.Method == http.MethodPost && r.URL != nil &&
		r.URL.Hostname() == sandboxHoneypotReportHost && r.URL.Path == sandboxRuleReportPath && r.URL.RawQuery == ""
}

func (p *EgressProxy) verifyProxyEgressRuleReportToken(token string) (sandboxProxyTokenClaims, error) {
	claims, err := p.decodeProxyToken(token)
	if err != nil {
		return sandboxProxyTokenClaims{}, err
	}
	return claims, nil
}

func (p *EgressProxy) serveAuthorizedHTTP(w http.ResponseWriter, r *http.Request, claims sandboxProxyTokenClaims, markEstablished func() bool) {
	w.Header().Set(runner.EgressSyntheticHeader, runner.EgressSyntheticDenied)
	if r.Method != claims.Method || claims.Scheme != "http" {
		http.Error(w, "sandbox egress request does not match its authorization", http.StatusForbidden)
		return
	}
	host, port, scheme, err := egressDestination(r)
	if err != nil || scheme != claims.Scheme || port != claims.Port || !sameEgressHost(host, claims.Host) {
		http.Error(w, "sandbox egress request does not match its authorization", http.StatusForbidden)
		return
	}
	requestHost := strings.TrimSpace(r.Host)
	if requestHost == "" {
		requestHost = r.URL.Host
	}
	if !sameEgressAuthority(requestHost, claims.HTTPHost, claims.Port) {
		http.Error(w, "sandbox egress HTTP host does not match its authorization", http.StatusForbidden)
		return
	}
	address, decision, err := p.checkEgressRequest(r.Context(), EgressPolicyRequest{
		TaskID: claims.TaskID, IntentID: claims.IntentID, Host: claims.Host, Port: claims.Port, Scheme: claims.Scheme,
		Method:     r.Method,
		TargetPath: egressRequestTargetPath(r), TargetFingerprint: egressRequestTargetFingerprint(r),
	})
	if err != nil {
		writeDestinationFailure(w, err, decision.Code)
		return
	}
	hostDetection, err := p.authorizeHTTPHostWithIntent(r.Context(), claims.TaskID, claims.IntentID, r, claims.Host, claims.Port, claims.Scheme)
	if err != nil {
		http.Error(w, "sandbox egress denied", http.StatusForbidden)
		return
	}
	if !markEstablished() {
		http.Error(w, "sandbox egress registration was revoked", http.StatusForbidden)
		return
	}
	request := r.Clone(r.Context())
	request.RequestURI = ""
	runner.StripSandboxProxyHeaders(request.Header)
	runner.StripSandboxProxyHeaders(request.Trailer)
	request.Header.Del(sandboxHoneypotHeader)
	request.Header.Del(honeypotrules.ProxyRuleBlockingHeader)
	request.URL = cloneURL(r.URL)
	request.URL.Scheme = "http"
	request.URL.Host = net.JoinHostPort(claims.Host, strconv.Itoa(claims.Port))
	request.Host = claims.HTTPHost
	targetAuthority := net.JoinHostPort(claims.Host, strconv.Itoa(claims.Port))
	transport := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, target string) (net.Conn, error) {
			if network != "tcp" || target != targetAuthority {
				return nil, errors.New("sandbox egress target dial does not match its authorization")
			}
			return p.dialer.DialContext(ctx, network, net.JoinHostPort(address.String(), strconv.Itoa(claims.Port)))
		},
	}
	defer transport.CloseIdleConnections()
	response, err := transport.RoundTrip(request)
	if err != nil {
		http.Error(w, "sandbox egress request failed", http.StatusBadGateway)
		return
	}
	defer response.Body.Close()
	if decision.DetectHoneypot || hostDetection {
		bodyPrefix, readErr := io.ReadAll(io.LimitReader(response.Body, runner.HoneypotBodyScanLimit+1))
		if readErr != nil {
			log.Printf("[sandbox-egress] task %d honeypot response sampling failed: %v", claims.TaskID, readErr)
		}
		if signal := runner.DetectHTTPHoneypotForURL(request.URL.String(), response.Header, bodyPrefix); signal != nil {
			var redirects []runner.HoneypotRedirectDestination
			if signal.Signal == "interaction_trap" {
				redirects = runner.PublicCollectionRedirectDestinations(request.URL.String(), response.Header.Values("Location"))
			}
			targetURL := claims.Scheme + "://" + net.JoinHostPort(claims.Host, strconv.Itoa(claims.Port)) + egressRequestTargetPath(r)
			evidence := runner.BoundedHoneypotEvidence(response.StatusCode, response.Header, bodyPrefix)
			evidence.BodyTruncated = evidence.BodyTruncated || readErr != nil
			reportErr := p.reportHoneypot(r.Context(), claims.TaskID, claims.IntentID, claims.Host, claims.Port, claims.Scheme,
				signal, redirects, targetURL, r.Method, evidence)
			if signal.Confidence == "high" {
				w.Header().Set(runner.EgressSyntheticHeader, runner.EgressSyntheticIsolated)
				if reportErr != nil {
					log.Printf("[sandbox-egress] task %d high-confidence target honeypot report failed: %v", claims.TaskID, reportErr)
					http.Error(w, "target asset isolated by anti-honeypot", http.StatusServiceUnavailable)
					return
				}
				http.Error(w, "target asset isolated by anti-honeypot", http.StatusUnavailableForLegalReasons)
				return
			}
			if reportErr != nil {
				log.Printf("[sandbox-egress] task %d target honeypot review signal report failed: %v", claims.TaskID, reportErr)
			}
		}
		response.Body = io.NopCloser(io.MultiReader(bytes.NewReader(bodyPrefix), response.Body))
	}
	w.Header().Del(runner.EgressSyntheticHeader)
	for key, values := range response.Header {
		if strings.EqualFold(key, runner.EgressSyntheticHeader) {
			continue
		}
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(response.StatusCode)
	if _, err := io.Copy(w, response.Body); err != nil {
		return
	}
}

type egressHoneypotClassification struct {
	Signal        string                               `json:"signal"`
	Confidence    string                               `json:"confidence"`
	Redirects     []runner.HoneypotRedirectDestination `json:"redirects,omitempty"`
	TargetURL     string                               `json:"target_url,omitempty"`
	RequestMethod string                               `json:"request_method,omitempty"`
	Evidence      *runner.HoneypotEvidence             `json:"evidence,omitempty"`
}

func (p *EgressProxy) serveAuthorizedHoneypotReport(w http.ResponseWriter, r *http.Request, claims sandboxProxyTokenClaims) {
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || !claims.DetectHoneypot {
		http.Error(w, "sandbox honeypot report is not authorized", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxEgressHoneypotReportBytes)
	var classification egressHoneypotClassification
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&classification); err != nil {
		http.Error(w, "sandbox honeypot report is invalid", http.StatusBadRequest)
		return
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		http.Error(w, "sandbox honeypot report is invalid", http.StatusBadRequest)
		return
	}
	if !validEgressHoneypotClassification(classification) {
		http.Error(w, "sandbox honeypot classification is invalid", http.StatusBadRequest)
		return
	}
	reporter, ok := p.policy.(egressTargetHoneypotReporter)
	if !ok {
		http.Error(w, "sandbox honeypot reporting is unavailable", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), egressPolicyTimeout)
	defer cancel()
	if err := reporter.ReportTargetHoneypot(ctx, EgressHoneypotReport{
		TaskID: claims.TaskID, IntentID: claims.IntentID, Host: claims.Host, Port: claims.Port, Scheme: claims.Scheme,
		Signal: classification.Signal, Confidence: classification.Confidence, Redirects: classification.Redirects,
		TargetURL: classification.TargetURL, RequestMethod: classification.RequestMethod, Evidence: classification.Evidence,
	}); err != nil {
		log.Printf("[sandbox-egress] task %d target honeypot policy report failed: %v", claims.TaskID, err)
		http.Error(w, "sandbox honeypot reporting failed", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type egressHoneypotPathCheck struct {
	Host              string `json:"host"`
	Port              int    `json:"port"`
	Scheme            string `json:"scheme"`
	Method            string `json:"method,omitempty"`
	TargetPath        string `json:"target_path"`
	TargetFingerprint string `json:"target_fingerprint"`
}

func (p *EgressProxy) serveAuthorizedHoneypotPathCheck(w http.ResponseWriter, r *http.Request, claims sandboxProxyTokenClaims) {
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || !claims.DetectHoneypot || claims.Scheme != "https" || claims.Method != http.MethodConnect {
		http.Error(w, "sandbox honeypot path check is not authorized", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2<<10)
	var check egressHoneypotPathCheck
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&check); err != nil || decoder.Decode(&struct{}{}) != io.EOF {
		http.Error(w, "sandbox honeypot path check is invalid", http.StatusBadRequest)
		return
	}
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(check.Host)), ".")
	claimHost := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(claims.Host)), ".")
	safePath := db.SanitizeEgressTargetPath(check.TargetPath)
	if host == "" || host != claimHost || check.Port != claims.Port || check.Scheme != claims.Scheme || safePath == "" || safePath != check.TargetPath || !db.IsValidEgressTargetFingerprint(check.TargetFingerprint) {
		http.Error(w, "sandbox honeypot path check does not match its capability", http.StatusForbidden)
		return
	}
	decision, err := p.policy.Authorize(r.Context(), EgressPolicyRequest{
		TaskID: claims.TaskID, IntentID: claims.IntentID, Host: host, Port: check.Port, Scheme: check.Scheme,
		Method: check.Method, ResolvedIP: claims.ResolvedIP,
		TargetPath: safePath, TargetFingerprint: check.TargetFingerprint,
	})
	if err != nil {
		log.Printf("[sandbox-egress] task %d HTTPS path policy check failed: %v", claims.TaskID, err)
		http.Error(w, "sandbox honeypot path check is unavailable", http.StatusServiceUnavailable)
		return
	}
	if !decision.Allowed {
		if runner.ValidEgressSyntheticReason(decision.Code) {
			w.Header().Set(runner.EgressSyntheticReasonHeader, decision.Code)
		}
		w.WriteHeader(http.StatusUnavailableForLegalReasons)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (p *EgressProxy) serveAuthorizedEgressRuleReport(w http.ResponseWriter, r *http.Request, claims sandboxProxyTokenClaims) {
	if r.Method != http.MethodPost || r.URL.RawQuery != "" {
		http.Error(w, "sandbox egress rule report is not authorized", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxEgressAdminRequestBytes)
	var report struct {
		RuleID string `json:"rule_id"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&report); err != nil || decoder.Decode(&struct{}{}) != io.EOF {
		http.Error(w, "sandbox egress rule report is invalid", http.StatusBadRequest)
		return
	}
	rule, ok := honeypotrules.Lookup(report.RuleID)
	if !ok {
		http.Error(w, "sandbox egress rule is unknown", http.StatusBadRequest)
		return
	}
	p.reportHardDeny(claims.TaskID, claims.IntentID, "honeypot_rule", rule.ID, claims.Host, claims.Port, "")
	w.WriteHeader(http.StatusNoContent)
}

func validEgressHoneypotClassification(classification egressHoneypotClassification) bool {
	validSignal := classification.Signal == "deception_fingerprint" || classification.Signal == "interaction_trap" ||
		classification.Signal == "malicious_file_delivery" || classification.Signal == "inconsistent_service"
	validConfidence := classification.Confidence == "low" || classification.Confidence == "medium" || classification.Confidence == "high"
	if !validSignal || !validConfidence || len(classification.Redirects) > 8 ||
		(len(classification.Redirects) > 0 && (classification.Signal != "interaction_trap" || classification.Confidence != "medium")) {
		return false
	}
	if classification.Evidence == nil {
		if classification.TargetURL != "" || classification.RequestMethod != "" {
			return false
		}
	} else if !runner.ValidHoneypotEvidence(classification.Evidence) ||
		len(classification.TargetURL) > runner.HoneypotEvidenceTargetURLBytesLimit ||
		!runner.ValidHoneypotHTTPMethod(classification.RequestMethod) {
		return false
	}
	for _, destination := range classification.Redirects {
		if strings.TrimSpace(destination.Host) == "" || destination.Port < 1 || destination.Port > 65535 {
			return false
		}
	}
	return true
}

func (p *EgressProxy) reportHoneypot(ctx context.Context, taskID, intentID int64, host string, port int, scheme string, signal *runner.HoneypotSignal,
	redirects []runner.HoneypotRedirectDestination, targetURL, requestMethod string, evidence *runner.HoneypotEvidence) error {
	if signal == nil {
		return nil
	}
	reporter, ok := p.policy.(egressTargetHoneypotReporter)
	if !ok {
		return errors.New("sandbox target honeypot reporting is unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, egressPolicyTimeout)
	defer cancel()
	return reporter.ReportTargetHoneypot(ctx, EgressHoneypotReport{
		TaskID: taskID, IntentID: intentID, Host: host, Port: port, Scheme: scheme,
		Signal: signal.Signal, Confidence: signal.Confidence, Redirects: redirects,
		TargetURL: targetURL, RequestMethod: requestMethod, Evidence: evidence,
	})
}

func (p *EgressProxy) serveAuthorizedConnect(w http.ResponseWriter, r *http.Request, claims sandboxProxyTokenClaims, markEstablished func() bool) {
	if r.Method != http.MethodConnect || (claims.Scheme != "http" && claims.Scheme != "https") ||
		(claims.Scheme == "https" && claims.Method != http.MethodConnect) ||
		(claims.Scheme == "http" && claims.Method == http.MethodConnect) {
		http.Error(w, "sandbox egress tunnel does not match its authorization", http.StatusForbidden)
		return
	}
	host, port, err := splitEgressHostPort(r.Host, claims.Port)
	if err != nil || port != claims.Port || !sameEgressHost(host, claims.Host) {
		http.Error(w, "sandbox egress tunnel does not match its authorization", http.StatusForbidden)
		return
	}
	address, decision, err := p.checkEgressRequest(r.Context(), EgressPolicyRequest{
		TaskID: claims.TaskID, IntentID: claims.IntentID, Host: claims.Host, Port: claims.Port, Scheme: claims.Scheme,
		Method: r.Method,
	})
	if err != nil {
		writeDestinationFailure(w, err, decision.Code)
		return
	}
	upstream, err := p.dialer.DialContext(r.Context(), "tcp", net.JoinHostPort(address.String(), strconv.Itoa(claims.Port)))
	if err != nil {
		http.Error(w, "sandbox egress tunnel failed", http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	if !markEstablished() {
		http.Error(w, "sandbox egress registration was revoked", http.StatusForbidden)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "sandbox egress does not support tunnels", http.StatusInternalServerError)
		return
	}
	client, buffered, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	stopOnCancel := context.AfterFunc(r.Context(), func() {
		_ = client.Close()
		_ = upstream.Close()
	})
	defer stopOnCancel()
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	if buffered.Reader.Buffered() > 0 {
		if _, err := io.CopyN(upstream, buffered, int64(buffered.Reader.Buffered())); err != nil {
			return
		}
	}
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(upstream, client)
		close(done)
	}()
	_, _ = io.Copy(client, upstream)
	<-done
}

func sameEgressHost(left, right string) bool {
	return strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(left), "."), strings.TrimSuffix(strings.TrimSpace(right), "."))
}

func sameEgressAuthority(left, right string, defaultPort int) bool {
	leftHost, leftPort, leftErr := splitEgressHostPort(left, defaultPort)
	rightHost, rightPort, rightErr := splitEgressHostPort(right, defaultPort)
	return leftErr == nil && rightErr == nil && leftPort == rightPort && sameEgressHost(leftHost, rightHost)
}

func cloneURL(source *url.URL) *url.URL {
	if source == nil {
		return &url.URL{}
	}
	copy := *source
	return &copy
}

func writeEgressJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
