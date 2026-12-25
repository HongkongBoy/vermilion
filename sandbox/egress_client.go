package sandbox

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// EgressAdminClient is used only by the trusted Sandbox Supervisor. It never
// reaches the Runner data listener, so a task container cannot self-register a
// source address or retain an old task's policy after cleanup.
type EgressAdminClient struct {
	endpoint   string
	token      string
	supervisor string
	http       *http.Client
}

func NewEgressAdminClient(endpoint, token, supervisor string) (*EgressAdminClient, error) {
	return NewEgressAdminClientWithTLS(endpoint, token, supervisor, nil)
}

// NewEgressAdminClientWithTLS uses deployment-provided trust material for the
// Supervisor-to-egress control link. It never disables certificate validation.
func NewEgressAdminClientWithTLS(endpoint, token, supervisor string, tlsConfig *tls.Config) (*EgressAdminClient, error) {
	endpoint = strings.TrimRight(strings.TrimSpace(endpoint), "/")
	token = strings.TrimSpace(token)
	supervisor = strings.TrimSpace(supervisor)
	if _, err := validControlPlaneURL(endpoint, "sandbox egress admin endpoint"); err != nil {
		return nil, err
	}
	if token == "" || supervisor == "" {
		return nil, errors.New("sandbox egress admin token and supervisor instance are required")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	if tlsConfig != nil {
		transport.TLSClientConfig = tlsConfig.Clone()
	}
	return &EgressAdminClient{
		endpoint:   endpoint,
		token:      token,
		supervisor: supervisor,
		http: &http.Client{
			Timeout:   5 * time.Second,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("sandbox egress admin redirects are not allowed")
			},
		},
	}, nil
}

func (c *EgressAdminClient) Ready(ctx context.Context) error {
	return c.request(ctx, http.MethodGet, "/v1/health", nil, http.StatusOK)
}

func (c *EgressAdminClient) VerifyNetwork(ctx context.Context, subnet string) error {
	return c.request(ctx, http.MethodPost, "/v1/networks/verify", map[string]string{"subnet": subnet}, http.StatusNoContent)
}

func (c *EgressAdminClient) AuthorizeNetworkPool(ctx context.Context, taskID int64, subnet string) error {
	if taskID <= 0 {
		return errors.New("task network pool task ID is invalid")
	}
	return c.request(ctx, http.MethodPost, "/v1/networks/authorize", EgressNetworkPoolRequest{TaskID: taskID, Subnet: subnet}, http.StatusNoContent)
}

func (c *EgressAdminClient) Register(ctx context.Context, taskID int64, runnerIP string) error {
	if taskID <= 0 || strings.TrimSpace(runnerIP) == "" {
		return errors.New("sandbox egress registration is invalid")
	}
	return c.request(ctx, http.MethodPut, "/v1/registrations/"+strconv.FormatInt(taskID, 10), map[string]string{
		"runner_ip":  strings.TrimSpace(runnerIP),
		"supervisor": c.supervisor,
	}, http.StatusNoContent)
}

func (c *EgressAdminClient) SetRegistrationPaused(ctx context.Context, taskID int64, runnerIP, holdID string, paused bool) error {
	if taskID <= 0 || strings.TrimSpace(runnerIP) == "" || strings.TrimSpace(holdID) == "" {
		return errors.New("invalid sandbox egress transition")
	}
	action := "suspend"
	if !paused {
		action = "resume"
	}
	return c.request(ctx, http.MethodPost, "/v1/registrations/"+strconv.FormatInt(taskID, 10), map[string]string{
		"runner_ip": runnerIP, "supervisor": c.supervisor, "action": action, "hold_id": holdID,
	}, http.StatusNoContent)
}

func (c *EgressAdminClient) Unregister(ctx context.Context, taskID int64) error {
	if taskID <= 0 {
		return errors.New("sandbox egress task id is invalid")
	}
	return c.request(ctx, http.MethodDelete, "/v1/registrations/"+strconv.FormatInt(taskID, 10)+"?supervisor="+url.QueryEscape(c.supervisor), nil, http.StatusNoContent)
}

func (c *EgressAdminClient) UnregisterAndClose(ctx context.Context, taskID int64) error {
	if taskID <= 0 {
		return errors.New("sandbox egress task id is invalid")
	}
	query := url.Values{}
	query.Set("supervisor", c.supervisor)
	query.Set("close_active", "true")
	path := "/v1/registrations/" + strconv.FormatInt(taskID, 10) + "?" + query.Encode()
	return c.request(ctx, http.MethodDelete, path, nil, http.StatusOK)
}

func (c *EgressAdminClient) ClearSupervisor(ctx context.Context) error {
	return c.request(ctx, http.MethodDelete, "/v1/registrations?supervisor="+url.QueryEscape(c.supervisor), nil, http.StatusNoContent)
}

func (c *EgressAdminClient) request(ctx context.Context, method, path string, body any, want int) error {
	if c == nil || c.http == nil {
		return errors.New("sandbox egress admin client is unavailable")
	}
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.endpoint+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	response, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("sandbox egress admin request: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != want {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		if path == "/v1/networks/authorize" && response.StatusCode == http.StatusConflict {
			return errors.New("task network pool overlaps task target scope")
		}
		return fmt.Errorf("sandbox egress admin request: status %d", response.StatusCode)
	}
	return nil
}
