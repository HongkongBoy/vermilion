<<<<<<< ours
package llmrec

import (
	"context"
	"iter"
	"os"
	"testing"

	"vermilion/db"
	"github.com/google/uuid"
	"norma/llm"
	"norma/transcript"
)

type completeProvider struct{}

func (completeProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func (completeProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{
		Role: llm.RoleAssistant,
		Content: []llm.ContentBlock{
			{Type: llm.BlockThinking, Thinking: "reasoning"},
			llm.TextBlock("answer"),
		},
	}, "stop", llm.Usage{InputTokens: 7, OutputTokens: 3}, nil
}

func TestTaskIDContextUsesExplicitRegistryID(t *testing.T) {
	ctx := WithTaskID(context.Background(), " 42 ")
	if got := TaskIDFrom(ctx); got != "42" {
		t.Fatalf("TaskIDFrom()=%q want 42", got)
	}
	if got := TaskIDFrom(WithTaskID(ctx, "   ")); got != "42" {
		t.Fatalf("blank task id should preserve parent context, got %q", got)
	}
	if got := TaskIDFrom(nil); got != "" {
		t.Fatalf("nil context returned %q", got)
	}
}

func TestParseSessionFallbackIsExplorationScoped(t *testing.T) {
	taskID, worker := parseSession("exp12-worker-i99")
	if taskID != "12" || worker != "worker" {
		t.Fatalf("parseSession()=(%q,%q)", taskID, worker)
	}
	if taskID, worker := parseSession("not-a-task"); taskID != "" || worker != "" {
		t.Fatalf("unexpected non-session parse: (%q,%q)", taskID, worker)
	}
}

func TestCompleteForwardsAtomicResponse(t *testing.T) {
	recorder := Wrap(completeProvider{}, nil, "model", "profile", "", "", func() bool { return false })
	msg, stopReason, usage, err := recorder.Complete(context.Background(), llm.CompletionRequest{})
	if err != nil {
		t.Fatalf("Complete() error: %v", err)
	}
	if got := msg.Text(); got != "answer" {
		t.Fatalf("Complete() text=%q want answer", got)
	}
	if stopReason != "stop" {
		t.Fatalf("Complete() stop reason=%q want stop", stopReason)
	}
	if usage.InputTokens != 7 || usage.OutputTokens != 3 {
		t.Fatalf("Complete() usage=%+v", usage)
	}
}

type meteredStreamProvider struct{ completeProvider }

func (meteredStreamProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 23}}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, Usage: llm.Usage{OutputTokens: 5}}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func TestSideUsageRecordedOnceOnConsumerCancellation(t *testing.T) {
	dsn := os.Getenv("VERMILION_PG_DSN")
	if dsn == "" {
		t.Skip("requires isolated VERMILION_PG_DSN")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	for _, early := range []bool{false, true} {
		profile := "btw-metering-" + uuid.NewString()
		ctx, cancel := context.WithCancel(transcript.WithSessionID(t.Context(), "exp0-btw-test"))
		recorder := Wrap(meteredStreamProvider{}, pg, "fixture", profile, "", "", func() bool { return false })
		for event, err := range recorder.Stream(ctx, llm.CompletionRequest{}) {
			if err != nil {
				t.Fatal(err)
			}
			if early && event.Type == llm.SEMessageDelta {
				cancel()
				break // Consumer exits before the provider can return a cancellation event.
			}
		}
		cancel()
		var count, input, output int
		var worker, status string
		err = pg.QueryRow(`SELECT count(*),max(input_tokens),max(output_tokens),max(worker),max(status)
FROM llm_usage WHERE profile_name=$1`, profile).Scan(&count, &input, &output, &worker, &status)
		_, _ = pg.Exec(`DELETE FROM llm_usage WHERE profile_name=$1`, profile)
		if err != nil {
			t.Fatal(err)
		}
		wantStatus := "ok"
		if early {
			wantStatus = "error"
		}
		if count != 1 || input != 23 || output != 5 || worker != "btw" || status != wantStatus {
			t.Fatalf("early=%v: count=%d usage=%d/%d worker=%q status=%q", early, count, input, output, worker, status)
		}
	}
}
=======
package llmrec

import (
	"context"
	"errors"
	"iter"
	"os"
	"testing"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
	"github.com/google/uuid"
	"github.com/wpsec/ARTEX-local/db"
)

type completeProvider struct{}

func (completeProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func (completeProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{
		Role: llm.RoleAssistant,
		Content: []llm.ContentBlock{
			{Type: llm.BlockThinking, Thinking: "reasoning"},
			llm.TextBlock("answer"),
		},
	}, "stop", llm.Usage{InputTokens: 7, OutputTokens: 3}, nil
}

func TestTaskIDContextUsesExplicitRegistryID(t *testing.T) {
	ctx := WithTaskID(context.Background(), " 42 ")
	if got := TaskIDFrom(ctx); got != "42" {
		t.Fatalf("TaskIDFrom()=%q want 42", got)
	}
	if got := TaskIDFrom(WithTaskID(ctx, "   ")); got != "42" {
		t.Fatalf("blank task id should preserve parent context, got %q", got)
	}
	if got := TaskIDFrom(nil); got != "" {
		t.Fatalf("nil context returned %q", got)
	}
}

func TestParseSessionFallbackIsExplorationScoped(t *testing.T) {
	taskID, worker := parseSession("exp12-worker-i99")
	if taskID != "12" || worker != "worker" {
		t.Fatalf("parseSession()=(%q,%q)", taskID, worker)
	}
	if taskID, worker := parseSession("not-a-task"); taskID != "" || worker != "" {
		t.Fatalf("unexpected non-session parse: (%q,%q)", taskID, worker)
	}
}

func TestCompleteForwardsAtomicResponse(t *testing.T) {
	recorder := Wrap(completeProvider{}, nil, "model", "profile", "", "", func() bool { return false })
	msg, stopReason, usage, err := recorder.Complete(context.Background(), llm.CompletionRequest{})
	if err != nil {
		t.Fatalf("Complete() error: %v", err)
	}
	if got := msg.Text(); got != "answer" {
		t.Fatalf("Complete() text=%q want answer", got)
	}
	if stopReason != "stop" {
		t.Fatalf("Complete() stop reason=%q want stop", stopReason)
	}
	if usage.InputTokens != 7 || usage.OutputTokens != 3 {
		t.Fatalf("Complete() usage=%+v", usage)
	}
}

type admissionCountingProvider struct {
	completeProvider
	streamCalls   int
	completeCalls int
	lastRequest   llm.CompletionRequest
}

func (p *admissionCountingProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.streamCalls++
	p.lastRequest = req
	return func(func(llm.StreamEvent, error) bool) {}
}

func (p *admissionCountingProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.completeCalls++
	p.lastRequest = req
	return p.completeProvider.Complete(ctx, req)
}

func TestTaskAdmissionRejectsCallsBeforeProvider(t *testing.T) {
	provider := &admissionCountingProvider{}
	denied := errors.New("task token limit reached")
	var admittedTaskIDs []string
	recorder := WrapWithUsageObserverAndAdmission(provider, nil, "model", "profile", "", "", func() bool { return false }, nil, func(_ context.Context, taskID string, _ *llm.CompletionRequest) (func(), error) {
		admittedTaskIDs = append(admittedTaskIDs, taskID)
		return nil, denied
	})
	ctx := WithTaskID(context.Background(), "task-42")

	if _, _, _, err := recorder.Complete(ctx, llm.CompletionRequest{}); !errors.Is(err, denied) {
		t.Fatalf("Complete() error=%v want admission error", err)
	}
	for _, err := range recorder.Stream(ctx, llm.CompletionRequest{}) {
		if !errors.Is(err, denied) {
			t.Fatalf("Stream() error=%v want admission error", err)
		}
	}
	if provider.completeCalls != 0 || provider.streamCalls != 0 {
		t.Fatalf("provider received denied calls: complete=%d stream=%d", provider.completeCalls, provider.streamCalls)
	}
	if len(admittedTaskIDs) != 2 || admittedTaskIDs[0] != "task-42" || admittedTaskIDs[1] != "task-42" {
		t.Fatalf("admission task ids=%v want two task-42 entries", admittedTaskIDs)
	}
}

func TestTaskAdmissionSkipsNonTaskCalls(t *testing.T) {
	provider := &admissionCountingProvider{}
	admissionCalls := 0
	recorder := WrapWithUsageObserverAndAdmission(provider, nil, "model", "profile", "", "", func() bool { return false }, nil, func(context.Context, string, *llm.CompletionRequest) (func(), error) {
		admissionCalls++
		return nil, errors.New("unexpected admission")
	})
	if _, _, _, err := recorder.Complete(context.Background(), llm.CompletionRequest{}); err != nil {
		t.Fatalf("Complete() error: %v", err)
	}
	for _, err := range recorder.Stream(context.Background(), llm.CompletionRequest{}) {
		if err != nil {
			t.Fatalf("Stream() error: %v", err)
		}
	}
	if admissionCalls != 0 || provider.completeCalls != 1 || provider.streamCalls != 1 {
		t.Fatalf("admission=%d provider complete=%d stream=%d", admissionCalls, provider.completeCalls, provider.streamCalls)
	}
}

func TestTaskAdmissionCanClampRequestOutputTokens(t *testing.T) {
	for _, mode := range []string{"complete", "stream"} {
		t.Run(mode, func(t *testing.T) {
			provider := &admissionCountingProvider{}
			recorder := WrapWithUsageObserverAndAdmission(
				provider, nil, "model", "profile", "", "", func() bool { return false }, nil,
				func(_ context.Context, _ string, req *llm.CompletionRequest) (func(), error) {
					req.MaxTokens = 17
					return func() {}, nil
				},
			)
			request := llm.CompletionRequest{MaxTokens: 4096}
			if mode == "complete" {
				if _, _, _, err := recorder.Complete(WithTaskID(context.Background(), "task-42"), request); err != nil {
					t.Fatalf("Complete() error: %v", err)
				}
			} else {
				for _, err := range recorder.Stream(WithTaskID(context.Background(), "task-42"), request) {
					if err != nil {
						t.Fatalf("Stream() error: %v", err)
					}
				}
			}
			if provider.lastRequest.MaxTokens != 17 || request.MaxTokens != 4096 {
				t.Fatalf("provider request max_tokens=%d, caller request max_tokens=%d", provider.lastRequest.MaxTokens, request.MaxTokens)
			}
		})
	}
}

type meteredStreamProvider struct{ completeProvider }

func (meteredStreamProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 23}}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "合成回复"}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, Usage: llm.Usage{OutputTokens: 5}}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func TestSideUsageRecordedOnceOnConsumerCancellation(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("requires isolated ARTEX_PG_DSN")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	if err := pg.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	for _, early := range []bool{false, true} {
		profile := "btw-metering-" + uuid.NewString()
		ctx, cancel := context.WithCancel(transcript.WithSessionID(t.Context(), "exp0-btw-test"))
		ctx = WithTaskID(ctx, profile)
		observed := 0
		recorder := WrapWithUsageObserver(meteredStreamProvider{}, pg, "fixture", profile, "", "", func() bool { return false }, func(id string, err error) {
			observed++
			if id != profile || err != nil {
				t.Errorf("用量已完整返回，提前结束不应报计量失败: %v", err)
			}
		})
		for event, err := range recorder.Stream(ctx, llm.CompletionRequest{}) {
			if err != nil {
				t.Fatal(err)
			}
			if early && event.Type == llm.SEMessageDelta {
				cancel()
				break // Consumer exits before the provider can return a cancellation event.
			}
		}
		cancel()
		if observed != 1 {
			t.Errorf("用量回调次数 %d，期望 1", observed)
		}
		var count, input, output int
		var worker, status string
		err = pg.QueryRow(`SELECT count(*),max(input_tokens),max(output_tokens),max(worker),max(status)
FROM llm_usage WHERE profile_name=$1`, profile).Scan(&count, &input, &output, &worker, &status)
		_, _ = pg.Exec(`DELETE FROM llm_usage WHERE profile_name=$1`, profile)
		if err != nil {
			t.Fatal(err)
		}
		wantStatus := "ok"
		if early {
			wantStatus = "error"
		}
		if count != 1 || input != 23 || output != 5 || worker != "btw" || status != wantStatus {
			t.Fatalf("early=%v: count=%d usage=%d/%d worker=%q status=%q", early, count, input, output, worker, status)
		}
	}
}

func TestUsageObserverRunsAfterTaskUsageIsPersisted(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("requires isolated ARTEX_PG_DSN")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	if err := pg.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}

	taskID := "usage-observer-" + uuid.NewString()
	profile := "usage-observer-" + uuid.NewString()
	defer func() {
		if _, err := pg.Exec(`DELETE FROM llm_usage WHERE profile_name=$1`, profile); err != nil {
			t.Errorf("delete observer usage row: %v", err)
		}
	}()

	observed := false
	recorder := WrapWithUsageObserver(completeProvider{}, pg, "fixture", profile, "", "", func() bool { return false }, func(id string, recordErr error) {
		observed = true
		if id != taskID || recordErr != nil {
			t.Errorf("observer received task=%q err=%v", id, recordErr)
			return
		}
		total, err := pg.TaskLLMTokenTotal(id)
		if err != nil {
			t.Errorf("read usage from observer: %v", err)
		} else if total != 10 {
			t.Errorf("observer ran before usage was persisted: total=%d want 10", total)
		}
	})
	if _, _, _, err := recorder.Complete(WithTaskID(context.Background(), taskID), llm.CompletionRequest{}); err != nil {
		t.Fatal(err)
	}
	if !observed {
		t.Fatal("usage observer was not called")
	}
}

func TestUsageObserverDistinguishesUnmeteredResponsesFromProviderErrors(t *testing.T) {
	// 空模型和零用量不会写入数据库，仍须通知任务额度检查。
	for _, tc := range []struct {
		name        string
		output      llm.StreamEvent
		providerErr error
		wantMissing bool
	}{
		{name: "成功但无用量", wantMissing: true},
		{name: "请求失败", providerErr: errors.New("fixture error")},
		{name: "空片段后失败", output: llm.StreamEvent{Type: llm.SETextDelta}, providerErr: context.Canceled},
		{name: "正文后失败", output: llm.StreamEvent{Type: llm.SETextDelta, Text: "部分回复"}, providerErr: context.Canceled, wantMissing: true},
		{name: "思考片段后失败", output: llm.StreamEvent{Type: llm.SEThinkingDelta, Text: "合成片段"}, providerErr: context.Canceled, wantMissing: true},
		{name: "工具调用后失败", output: llm.StreamEvent{Type: llm.SEToolUseStart}, providerErr: context.Canceled, wantMissing: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := emptyUsageProvider{output: tc.output, err: tc.providerErr}
			var calls int
			rec := WrapWithUsageObserver(provider, &db.DB{}, "", "", "", "", func() bool { return false }, func(id string, err error) {
				calls++
				if id != "42" || (err != nil) != tc.wantMissing {
					t.Fatalf("observer task=%s err=%v", id, err)
				}
			})
			var gotErr error
			for _, err := range rec.Stream(WithTaskID(t.Context(), "42"), llm.CompletionRequest{}) {
				if err != nil {
					gotErr = err
					break
				}
			}
			if !errors.Is(gotErr, tc.providerErr) {
				t.Fatalf("unexpected provider error: %v", gotErr)
			}
			if calls != 1 {
				t.Fatalf("usage observer calls=%d, want 1", calls)
			}
		})
	}
}

type emptyUsageProvider struct {
	completeProvider
	output llm.StreamEvent
	err    error
}

func (p emptyUsageProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if p.output.Type != "" && !yield(p.output, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, p.err)
	}
}
>>>>>>> theirs
