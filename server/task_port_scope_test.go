package server

import (
	"context"
	"encoding/json"
	"iter"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
	"github.com/wpsec/ARTEX-local/agent"
	"github.com/wpsec/ARTEX-local/db"
)

func TestExtractPortScopeFromTaskText(t *testing.T) {
	for _, tt := range []struct {
		response string
		ok       bool
	}{
		{`{"state":"restricted","allow":[],"deny":["1234","5000-5010"]}`, true},
		{`{"state":"uncertain","allow":[],"deny":[]}`, false},
		{`{"state":"restricted","allow":[],"deny":["70000"]}`, false},
		{`{"state":"none","allow":[]}`, false},
	} {
		provider := &scriptedLLMProvider{events: []llm.StreamEvent{
			{Type: llm.SETextDelta, Text: tt.response}, {Type: llm.SEMessageStop},
		}}
		scope, err := extractPortScope(t.Context(), provider, true, 1000, "合成任务", "请把 1234 和 5000 到 5010 留给别的业务，别碰它们")
		if (err == nil) != tt.ok || provider.calls != 1 {
			t.Fatalf("result=%+v calls=%d err=%v", scope, provider.calls, err)
		}
		if tt.ok && (len(scope.Deny) != 2 || scope.Deny[0] != "1234" || scope.Deny[1] != "5000-5010") {
			t.Fatalf("deny=%v", scope.Deny)
		}
	}
}

func TestExtractPortScopeSetsReasoningSafeTokenBudget(t *testing.T) {
	for _, tt := range []struct {
		in   int
		want int
	}{
		{in: 0, want: defaultPortScopeMaxTokens},
		{in: 1000, want: defaultPortScopeMaxTokens},
		{in: 20000, want: 20000},
		{in: maxPortScopeMaxTokens + 1, want: maxPortScopeMaxTokens},
	} {
		provider := &capturingPortScopeProvider{response: `{"state":"none","allow":[],"deny":[]}`}
		if _, err := extractPortScope(t.Context(), provider, true, tt.in, "合成任务", "无端口限制"); err != nil {
			t.Fatalf("in=%d err=%v", tt.in, err)
		}
		if provider.request.MaxTokens != tt.want {
			t.Fatalf("in=%d MaxTokens=%d want %d", tt.in, provider.request.MaxTokens, tt.want)
		}
	}
}

func TestTaskPortExtractionPauseRetryAndPreview(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer m.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	provider := &scriptedLLMProvider{events: []llm.StreamEvent{
		{Type: llm.SETextDelta, Text: `{"state":"uncertain","allow":[],"deny":[]}`}, {Type: llm.SEMessageStop},
	}}
	s := &Server{m: m, engine: NewEngine(m), ctx: ctx, closing: true, llmOn: true, llmProv: provider, llmCfg: agent.Config{Stream: true}}
	disabled := false
	task, err := s.createTaskWithOptions(ctx, "本地合成任务", "保留 1234，别碰它", db.TaskCreateOptions{AntiHoneypotEnabledOverride: &disabled})
	if err != nil {
		t.Fatal(err)
	}
	id, err := parseTaskID(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := m.pg.DeleteTask(id); err != nil {
			t.Errorf("clean test task: %v", err)
		}
	}()
	s.taskAgents = map[string]*taskAgentBundle{task.ID: {runtime: &taskLLMRuntime{s: s, taskID: task.ID, agentKey: "goals"}}}
	s.startTaskEngine(task)
	if !task.lifecycleSnapshot().Paused || s.engine.Started(task.ID) || provider.calls != 1 {
		t.Fatalf("uncertain scope started a task or skipped extraction, calls=%d", provider.calls)
	}
	provider.events[0].Text = `{"state":"restricted","allow":[],"deny":["1234"]}`
	if err := s.preparePortScope(ctx, task); err != nil {
		t.Fatal(err)
	}
	if err := s.preparePortScope(ctx, task); err != nil || provider.calls != 2 {
		t.Fatalf("scope extracted twice: %d %v", provider.calls, err)
	}
	provider.events[0].Text = `{"state":"restricted","allow":[],"deny":["4567"]}`
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"text":"4567 留给其他业务"}`))
	req.SetPathValue("id", task.ID)
	w := httptest.NewRecorder()
	s.previewConstraintPorts(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "4567") {
		t.Fatalf("preview status=%d", w.Code)
	}
	capture := &capturingPortScopeProvider{response: `{"state":"restricted","allow":[],"deny":["22"]}`}
	s.llmProv = capture
	req = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"description":"唯一授权目标是 192.168.10.205，禁止端口 22","goal":"仅预览端口约束"}`))
	req.SetPathValue("id", task.ID)
	w = httptest.NewRecorder()
	s.previewConstraintPorts(w, req)
	if w.Code != http.StatusOK || capture.calls != 1 || len(capture.request.Messages) != 1 {
		t.Fatalf("split preview status=%d calls=%d messages=%d body=%s", w.Code, capture.calls, len(capture.request.Messages), w.Body.String())
	}
	var captured map[string]string
	if err := json.Unmarshal([]byte(capture.request.Messages[0].Text()), &captured); err != nil {
		t.Fatalf("decode captured extraction input: %v", err)
	}
	if captured["description"] != "唯一授权目标是 192.168.10.205，禁止端口 22" || captured["goal"] != "仅预览端口约束" {
		t.Fatalf("split extraction input = %#v", captured)
	}
	policy, err := m.pg.TaskPortPolicy(id)
	if err != nil || policy.Allows(1234) || !policy.Allows(4567) {
		t.Fatalf("preview changed active policy: %s %v", policy.Summary(), err)
	}
	req = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"kind":"deny","text":"4567","enforcement":"target_port"}`))
	req.SetPathValue("id", task.ID)
	w = httptest.NewRecorder()
	s.addConstraint(w, req)
	policy, err = m.pg.TaskPortPolicy(id)
	if w.Code != http.StatusOK || err != nil || policy.Allows(4567) || policy.Allows(1234) {
		t.Fatalf("saved policy: %d %s %v", w.Code, policy.Summary(), err)
	}
}

type capturingPortScopeProvider struct {
	request  llm.CompletionRequest
	response string
	calls    int
}

func (p *capturingPortScopeProvider) Stream(_ context.Context, request llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.calls++
		p.request = request
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: p.response}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p *capturingPortScopeProvider) Complete(ctx context.Context, request llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return accumulateStreamForTest(ctx, p.Stream, request)
}
