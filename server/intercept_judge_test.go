package server

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/wpsec/ARTEX-local/intercept"
)

func TestFallbackJudgeKeepsReviewForUncertainCalls(t *testing.T) {
	pg := openSandboxIntegrationDB(t)
	pg.SetMaxOpenConns(1)
	if _, err := pg.Exec("CREATE TEMP TABLE settings (LIKE public.settings INCLUDING ALL)"); err != nil {
		t.Fatal(err)
	}
	reviewer := intercept.New(pg)
	if err := reviewer.SetJudgeConfig(intercept.JudgeConfig{
		Enabled: true, FailAction: "deny", AskTimeoutSeconds: 90, AskTimeoutAction: "deny",
	}); err != nil {
		t.Fatal(err)
	}
	before := reviewer.GetJudgeConfig()
	// These strings are review inputs only. No shell or HTTP client is involved.
	cases := []struct{ tool, args string }{
		{"Write", `{"file_path":"fixture.txt","content":"synthetic"}`},
		{"Bash", `{"command":"cat fixture.txt > result.txt"}`},
		{"Bash", `{"command":"ls | tee result.txt"}`},
		{"Bash", `{"command":"cat $INPUT"}`},
		{"Bash", `{"command":"rm -- fixture.txt"}`},
		{"Bash", `{"command":"chmod 600 fixture.txt"}`},
		{"Bash", `{"command":"unknown-fixture-command"}`},
		{"WebFetch", `{"method":"POST","url":"/fixture"}`},
		{"WebFetch", `{"method":"GET","url":"/fixture","body":"synthetic"}`},
	}
	var calls atomic.Int32
	reviewer.SetReviewer(func(_ context.Context, _ int64, _ string, input intercept.ReviewInput) (intercept.Decision, error) {
		calls.Add(1)
		if input.Background != nil {
			switch input.Background.Text {
			case "fixture 41":
				return intercept.Decision{Action: "ask"}, nil
			case "fixture 42":
				return intercept.Decision{Action: "deny"}, nil
			}
		}
		return intercept.Decision{}, errors.New("missing task-local review context")
	})
	var wg sync.WaitGroup
	for _, tc := range cases {
		for taskID, want := range map[string]string{"41": "ask", "42": "deny"} {
			wg.Go(func() {
				ctx := intercept.WithTaskContext(t.Context(), taskID, "fixture", nil)
				ctx = intercept.WithReviewContext(ctx, "", intercept.ReviewBackground{
					Source: intercept.BackgroundUserMessage, Text: "fixture " + taskID,
				})
				decision, reviewed := reviewer.Judge(ctx, tc.tool, json.RawMessage(tc.args))
				if !reviewed || decision.Action != want || decision.RuleID != 0 || decision.ModelFallback {
					t.Errorf("%s: missing review or decision shared across tasks", tc.tool)
				}
				if want == "ask" && (!decision.TimeoutEnabled || decision.TimeoutAction != "deny" || decision.TimeoutSeconds != 90) {
					t.Error("human approval timeout changed")
				}
			})
		}
	}
	wg.Wait()
	if int(calls.Load()) != 2*len(cases) || reviewer.GetJudgeConfig() != before {
		t.Fatal("review was skipped or judge settings changed")
	}
	private := errors.New("private-fixture\nmock-provider-detail")
	for _, tc := range []struct {
		err  error
		want string
	}{
		{private, "模型审批失败"},
		{errors.Join(private, context.DeadlineExceeded), "模型审批超时"},
		{errors.Join(private, context.Canceled), "模型审批已取消"},
	} {
		reviewer.SetReviewer(func(context.Context, int64, string, intercept.ReviewInput) (intercept.Decision, error) {
			return intercept.Decision{Message: private.Error()}, tc.err
		})
		for _, action := range []string{"deny", "ask"} {
			cfg := before
			cfg.FailAction = action
			if err := reviewer.SetJudgeConfig(cfg); err != nil {
				t.Fatal(err)
			}
			decision, reviewed := reviewer.Judge(t.Context(), "Write", json.RawMessage(cases[0].args))
			if !reviewed || !decision.ModelFallback || decision.Action != action {
				t.Fatal("review failure did not preserve the configured action")
			}
			if decision.Message != "[模型] "+tc.want+"，按失败策略处理" {
				t.Fatal("unexpected review history message or provider detail leaked")
			}
			if action == "ask" && (!decision.TimeoutEnabled || decision.TimeoutSeconds != 90 || decision.TimeoutAction != "deny") {
				t.Fatal("fallback lost the human review timeout")
			}
		}
	}
}

func newReviewBoundaryFixture(t *testing.T) (*intercept.Interceptor, *atomic.Int32) {
	t.Helper()
	pg := openSandboxIntegrationDB(t)
	pg.SetMaxOpenConns(1)
	if _, err := pg.Exec("CREATE TEMP TABLE settings (LIKE public.settings INCLUDING ALL)"); err != nil {
		t.Fatal(err)
	}
	reviewer := intercept.New(pg)
	if err := reviewer.SetJudgeConfig(intercept.JudgeConfig{
		Enabled: true, FailAction: "deny", TimeoutSeconds: 5, AskTimeoutSeconds: 90, AskTimeoutAction: "deny",
	}); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	reviewer.SetReviewer(func(context.Context, int64, string, intercept.ReviewInput) (intercept.Decision, error) {
		calls.Add(1)
		return intercept.Decision{Action: "deny", Message: "合成拒绝"}, nil
	})
	return reviewer, &calls
}

func TestReadOnlyJudgeSkipsModelAndCachesModelVerdicts(t *testing.T) {
	reviewer, calls := newReviewBoundaryFixture(t)
	for _, tc := range []struct{ tool, args string }{
		{"Bash", `{"command":"cat /etc/passwd"}`},
		{"Bash", `{"command":"curl -s https://example.test/"}`},
		{"WebFetch", `{"url":"https://example.test/"}`},
	} {
		decision, reviewed := reviewer.Judge(t.Context(), tc.tool, json.RawMessage(tc.args))
		if !reviewed || decision.Action != "allow" || decision.RuleName == "" || decision.ModelFallback {
			t.Fatalf("%s %s => %+v, reviewed=%v; want deterministic allow", tc.tool, tc.args, decision, reviewed)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("read-only deterministic rules called the model %d times", calls.Load())
	}
}

func TestFallbackJudgePreventsDecisionReplay(t *testing.T) {
	reviewer, calls := newReviewBoundaryFixture(t)
	writeArgs := json.RawMessage(`{"command":"cat a > b"}`)
	taskCtx := intercept.WithTaskContext(t.Context(), "41", "fixture", nil)
	first, reviewed := reviewer.Judge(taskCtx, "Bash", writeArgs)
	if !reviewed || first.Action != "deny" || first.ModelFallback || calls.Load() != 1 {
		t.Fatalf("write decision=%+v reviewed=%v calls=%d", first, reviewed, calls.Load())
	}
	second, reviewed := reviewer.Judge(taskCtx, "Bash", writeArgs)
	if !reviewed || second.Action != "deny" || second.ModelFallback || calls.Load() != 1 {
		t.Fatalf("cached decision=%+v calls=%d", second, calls.Load())
	}
	if second.Message == first.Message || !strings.Contains(second.Message, "缓存") {
		t.Fatalf("cached verdict was not marked: %q", second.Message)
	}
	ctx := intercept.WithReviewContext(taskCtx, "", intercept.ReviewBackground{
		Source: intercept.BackgroundUserMessage, Text: "新的用户指示",
	})
	if _, reviewed := reviewer.Judge(ctx, "Bash", writeArgs); !reviewed || calls.Load() != 2 {
		t.Fatalf("changed background reused cached verdict: calls=%d", calls.Load())
	}
	for _, other := range []context.Context{
		intercept.WithTaskContext(t.Context(), "42", "fixture", nil),
		intercept.WithTaskContext(t.Context(), "41", "another", nil),
		t.Context(), t.Context(),
	} {
		before := calls.Load()
		decision, reviewed := reviewer.Judge(other, "Bash", writeArgs)
		if !reviewed || decision.Action != "deny" || calls.Load() != before+1 {
			t.Fatal("decision crossed an authorization boundary")
		}
	}
	calls.Store(0)
	reviewer.SetReviewer(func(context.Context, int64, string, intercept.ReviewInput) (intercept.Decision, error) {
		calls.Add(1)
		return intercept.Decision{Action: "ask", Message: "合成转人工"}, nil
	})
	for range 2 {
		decision, reviewed := reviewer.Judge(taskCtx, "Bash", writeArgs)
		if !reviewed || decision.Action != "ask" || !decision.TimeoutEnabled || decision.TimeoutSeconds != 90 || decision.TimeoutAction != "deny" {
			t.Fatalf("ask decision=%+v reviewed=%v", decision, reviewed)
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("ask verdict was cached: calls=%d", calls.Load())
	}
	calls.Store(0)
	reviewer.SetReviewer(func(context.Context, int64, string, intercept.ReviewInput) (intercept.Decision, error) {
		calls.Add(1)
		return intercept.Decision{}, errors.New("合成模型失败")
	})
	for range 2 {
		decision, reviewed := reviewer.Judge(taskCtx, "Bash", writeArgs)
		if !reviewed || !decision.ModelFallback || decision.Action != "deny" {
			t.Fatalf("failure decision=%+v reviewed=%v", decision, reviewed)
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("model failure was cached: calls=%d", calls.Load())
	}
	calls.Store(0)
	reviewer.SetReviewer(func(context.Context, int64, string, intercept.ReviewInput) (intercept.Decision, error) {
		if calls.Add(1) == 1 {
			return intercept.Decision{Action: "allow"}, nil
		}
		return intercept.Decision{Action: "deny"}, nil
	})
	for _, want := range []string{"allow", "deny"} {
		decision, reviewed := reviewer.Judge(taskCtx, "Bash", writeArgs)
		if !reviewed || decision.Action != want {
			t.Fatal("reused permission for a side-effecting call")
		}
	}
}

func TestFallbackJudgeDiscardsInFlightDecisionOnReplacement(t *testing.T) {
	reviewer, _ := newReviewBoundaryFixture(t)
	ctx := intercept.WithTaskContext(t.Context(), "41", "fixture", nil)
	args := json.RawMessage(`{"file_path":"fixture.txt"}`)
	started := make(chan struct{})
	release := make(chan struct{})
	reviewer.SetReviewer(func(context.Context, int64, string, intercept.ReviewInput) (intercept.Decision, error) {
		close(started)
		<-release
		return intercept.Decision{Action: "deny"}, nil
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		reviewer.Judge(ctx, "Write", args)
	}()
	select {
	case <-started:
	case <-done:
		t.Fatal("first request did not reach the reviewer")
	}
	reviewer.SetReviewer(func(context.Context, int64, string, intercept.ReviewInput) (intercept.Decision, error) {
		return intercept.Decision{Action: "ask"}, nil
	})
	close(release)
	<-done
	if d, ok := reviewer.Judge(ctx, "Write", args); !ok || d.Action != "ask" || d.ModelFallback {
		t.Fatal("stale decision survived a reviewer replacement")
	}
}

func TestReadOnlyJudgeRespectsCustomPolicyPrompt(t *testing.T) {
	pg := openSandboxIntegrationDB(t)
	pg.SetMaxOpenConns(1)
	if _, err := pg.Exec("CREATE TEMP TABLE settings (LIKE public.settings INCLUDING ALL)"); err != nil {
		t.Fatal(err)
	}
	reviewer := intercept.New(pg)
	if err := reviewer.SetJudgeConfig(intercept.JudgeConfig{
		Enabled: true, Prompt: "自定义策略：所有命令都需要人工确认", FailAction: "deny",
		TimeoutSeconds: 5, AskTimeoutSeconds: 30, AskTimeoutAction: "deny",
	}); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	reviewer.SetReviewer(func(context.Context, int64, string, intercept.ReviewInput) (intercept.Decision, error) {
		calls.Add(1)
		return intercept.Decision{Action: "ask", Message: "自定义策略要求人工"}, nil
	})
	decision, reviewed := reviewer.Judge(t.Context(), "Bash", json.RawMessage(`{"command":"cat /etc/passwd"}`))
	if !reviewed || decision.Action != "ask" || calls.Load() != 1 {
		t.Fatalf("custom policy was bypassed: decision=%+v calls=%d", decision, calls.Load())
	}
	ctx := intercept.WithTaskContext(t.Context(), "41", "fixture", nil)
	reviewer.SetReviewer(func(context.Context, int64, string, intercept.ReviewInput) (intercept.Decision, error) {
		calls.Add(1)
		return intercept.Decision{Action: "deny"}, nil
	})
	for range 2 {
		decision, reviewed := reviewer.Judge(ctx, "Write", json.RawMessage(`{"file_path":"fixture"}`))
		if !reviewed || decision.Action != "deny" {
			t.Fatal("missing custom policy decision")
		}
	}
	if calls.Load() != 3 {
		t.Fatal("custom reviewer was skipped on repeated input")
	}
}
