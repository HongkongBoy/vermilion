package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"norma/llm"
)

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestIsQuotaExhaustedMessage(t *testing.T) {
	t.Parallel()
	positive := []string{
		`{"error":{"code":"insufficient_quota"}}`,
		`status 429: rate limit error: Token Plan quota exhausted`,
		`status 429: Too many requests: Token-Plan quota has been exhausted`,
		`status 429: rate limit error: insufficient_quota`,
		`RESOURCE_EXHAUSTED`,
		`You exceeded your current quota, please check your plan and billing details.`,
		`billing_not_active`,
		`credit balance is too low`,
		`账户余额不足，请充值`,
	}
	for _, message := range positive {
		if !IsQuotaExhaustedMessage(message) {
			t.Errorf("expected quota classification for %q", message)
		}
	}

	negative := []string{
		`status 429: rate limit exceeded`,
		`status 429: Token Plan tokens per minute quota exceeded`,
		`RESOURCE_EXHAUSTED: rate limit exceeded`,
		`too many requests per minute`,
		`quota exceeded for quota metric GenerateRequestsPerMinutePerProjectPerBaseModel`,
		`RESOURCE_EXHAUSTED: TPM quota exceeded`,
		`tokens per minute quota exceeded`,
		`rate_limit_exceeded: requests per second`,
		`status 401: invalid api key`,
		`status 401: insufficient_quota`,
		`HTTP 403: billing_hard_limit_reached`,
		`status 500: internal server error`,
		`status=503: insufficient_quota`,
		`context length exceeded`,
	}
	for _, message := range negative {
		if IsQuotaExhaustedMessage(message) {
			t.Errorf("unexpected quota classification for %q", message)
		}
	}
}

func TestQuotaAwareTransportOnlyNormalizesExplicitQuota429(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		status     int
		body       string
		wantStatus int
	}{
		{name: "quota", status: http.StatusTooManyRequests, body: `{"code":"insufficient_quota"}`, wantStatus: http.StatusPaymentRequired},
		{name: "token plan quota", status: http.StatusTooManyRequests, body: `{"message":"Too many requests: Token-Plan quota has been exhausted"}`, wantStatus: http.StatusPaymentRequired},
		{name: "ordinary rate limit", status: http.StatusTooManyRequests, body: `{"message":"rate limit exceeded"}`, wantStatus: http.StatusTooManyRequests},
		{name: "server error", status: http.StatusInternalServerError, body: `insufficient_quota`, wantStatus: http.StatusInternalServerError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := quotaAwareTransport{base: roundTripperFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: tt.status,
					Status:     http.StatusText(tt.status),
					Body:       io.NopCloser(strings.NewReader(tt.body)),
					Header:     make(http.Header),
				}, nil
			})}
			req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://example.invalid", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := transport.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tt.wantStatus {
				t.Fatalf("status=%d, want %d", resp.StatusCode, tt.wantStatus)
			}
			gotBody, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if string(gotBody) != tt.body {
				t.Fatalf("body=%q, want %q", gotBody, tt.body)
			}
		})
	}
}

func TestRequiredToolChoiceUsesProviderWireFormat(t *testing.T) {
	t.Parallel()
	const toolName = "submit_honeypot_assessment"
	tests := []struct {
		name string
		path string
		body string
		want map[string]any
	}{
		{
			name: "chat completions",
			path: "/v1/chat/completions",
			body: `{"tools":[{"type":"function","function":{"name":"submit_honeypot_assessment"}}]}`,
			want: map[string]any{"type": "function", "function": map[string]any{"name": toolName}},
		},
		{
			name: "responses",
			path: "/v1/responses",
			body: `{"tools":[{"type":"function","name":"submit_honeypot_assessment"}]}`,
			want: map[string]any{"type": "function", "name": toolName},
		},
		{
			name: "anthropic messages",
			path: "/v1/messages",
			body: `{"tools":[{"name":"submit_honeypot_assessment","input_schema":{}}]}`,
			want: map[string]any{"type": "tool", "name": toolName},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var outgoing []byte
			transport := quotaAwareTransport{base: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
				var err error
				outgoing, err = io.ReadAll(req.Body)
				if err != nil {
					return nil, err
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{}`)),
					Header:     make(http.Header),
				}, nil
			})}
			req, err := http.NewRequestWithContext(WithRequiredToolChoice(context.Background(), toolName), http.MethodPost, "https://llm.example.test"+tt.path, strings.NewReader(tt.body))
			if err != nil {
				t.Fatal(err)
			}
			resp, err := transport.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()

			var payload map[string]any
			if err := json.Unmarshal(outgoing, &payload); err != nil {
				t.Fatalf("outgoing request is not valid JSON: %v", err)
			}
			if got := payload["tool_choice"]; !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("tool_choice=%#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestRequiredToolChoiceRejectsMissingToolWithoutSendingRequest(t *testing.T) {
	t.Parallel()
	var sent atomic.Bool
	transport := quotaAwareTransport{base: roundTripperFunc(func(*http.Request) (*http.Response, error) {
		sent.Store(true)
		return nil, nil
	})}
	req, err := http.NewRequestWithContext(WithRequiredToolChoice(context.Background(), "expected_tool"), http.MethodPost, "https://llm.example.test/v1/messages", strings.NewReader(`{"tools":[{"name":"different_tool"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := transport.RoundTrip(req); err == nil {
		t.Fatal("expected missing required tool to fail")
	}
	if sent.Load() {
		t.Fatal("request was sent without the required tool schema")
	}
}

func TestProviderCompleteSendsRequiredToolChoice(t *testing.T) {
	t.Parallel()
	const toolName = "submit_honeypot_assessment"
	requestBody := make(chan []byte, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "request body unavailable", http.StatusBadRequest)
			return
		}
		requestBody <- body
		w.Header().Set("content-type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","tool_calls":[{"id":"call_fixture","type":"function","function":{"name":"submit_honeypot_assessment","arguments":"{\"assessment\":\"inconclusive\"}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`)
	}))
	defer upstream.Close()

	provider, err := ConfigFrom("openai", "test-model", upstream.URL, "fixture-key", "").NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	message, _, _, err := provider.Complete(WithRequiredToolChoice(context.Background(), toolName), llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("fixture")},
		Tools:    []llm.ToolSchema{{Name: toolName, InputSchema: map[string]any{"type": "object"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(<-requestBody, &payload); err != nil {
		t.Fatalf("outgoing provider request is not valid JSON: %v", err)
	}
	want := map[string]any{"type": "function", "function": map[string]any{"name": toolName}}
	if got := payload["tool_choice"]; !reflect.DeepEqual(got, want) {
		t.Fatalf("provider request tool_choice=%#v, want %#v", got, want)
	}
	if len(message.Content) != 1 || message.Content[0].Type != llm.BlockToolUse || message.Content[0].Name != toolName {
		t.Fatalf("provider tool response=%+v, want one %q tool call", message.Content, toolName)
	}
}

func TestProviderDoesNotRetryExplicitQuota429(t *testing.T) {
	t.Parallel()
	var requests atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.Header().Set("content-type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error":{"code":"insufficient_quota","message":"You exceeded your current quota"}}`)
	}))
	defer upstream.Close()

	provider, err := ConfigFrom("openai", "test-model", upstream.URL, "test-key", "").NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	var streamErr error
	for _, err := range provider.Stream(context.Background(), llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("ping")},
	}) {
		if err != nil {
			streamErr = err
		}
	}
	if streamErr == nil || !IsQuotaExhaustedMessage(streamErr.Error()) {
		t.Fatalf("expected explicit quota error, got %v", streamErr)
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("explicit quota request retried %d times, want exactly one request", got)
	}
}
