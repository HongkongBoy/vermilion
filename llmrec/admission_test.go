package llmrec

import (
	"context"
	"errors"
	"iter"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

type admissionLeaseProvider struct {
	completeCalls atomic.Int32
	streamCalls   atomic.Int32
}

func (p *admissionLeaseProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.completeCalls.Add(1)
	return llm.Message{}, "stop", llm.Usage{InputTokens: 1}, nil
}

func (p *admissionLeaseProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.streamCalls.Add(1)
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 1}}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, Usage: llm.Usage{OutputTokens: 1}}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func TestTaskAdmissionLeaseSpansUsageRecording(t *testing.T) {
	for _, mode := range []string{"complete", "stream"} {
		t.Run(mode, func(t *testing.T) {
			provider := &admissionLeaseProvider{}
			budgetReached := errors.New("task token limit reached")
			gate := make(chan struct{}, 1)
			observerStarted := make(chan struct{})
			resumeObserver := make(chan struct{})
			var resumeOnce sync.Once
			unblockObserver := func() { resumeOnce.Do(func() { close(resumeObserver) }) }
			defer unblockObserver()
			secondAttempted := make(chan struct{})
			secondAcquired := make(chan struct{})
			var attempts atomic.Int32
			var acquisitions atomic.Int32
			var observations atomic.Int32
			var usageRecorded atomic.Bool

			recorder := WrapWithUsageObserverAndAdmission(
				provider,
				nil,
				"model",
				"profile",
				"",
				"",
				func() bool { return false },
				func(string, error) {
					if observations.Add(1) == 1 {
						usageRecorded.Store(true)
						close(observerStarted)
						<-resumeObserver
					}
				},
				func(ctx context.Context, _ string, _ *llm.CompletionRequest) (func(), error) {
					if attempts.Add(1) == 2 {
						close(secondAttempted)
					}
					select {
					case gate <- struct{}{}:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
					if acquisitions.Add(1) == 2 {
						close(secondAcquired)
					}
					release := func() { <-gate }
					if usageRecorded.Load() {
						release()
						return nil, budgetReached
					}
					return release, nil
				},
			)

			invoke := func(ctx context.Context) error {
				if mode == "complete" {
					_, _, _, err := recorder.Complete(ctx, llm.CompletionRequest{})
					return err
				}
				for _, err := range recorder.Stream(ctx, llm.CompletionRequest{}) {
					if err != nil {
						return err
					}
				}
				return nil
			}

			firstDone := make(chan error, 1)
			go func() { firstDone <- invoke(WithTaskID(context.Background(), "task-1")) }()
			select {
			case <-observerStarted:
			case <-time.After(2 * time.Second):
				t.Fatal("usage observer did not start")
			}

			secondDone := make(chan error, 1)
			go func() { secondDone <- invoke(WithTaskID(context.Background(), "task-1")) }()
			select {
			case <-secondAttempted:
			case <-time.After(2 * time.Second):
				unblockObserver()
				t.Fatal("second call did not reach admission")
			}
			select {
			case <-secondAcquired:
				unblockObserver()
				t.Fatal("second call acquired admission before usage recording finished")
			case <-time.After(50 * time.Millisecond):
			}

			unblockObserver()
			select {
			case err := <-firstDone:
				if err != nil {
					t.Fatalf("first call failed: %v", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("first call did not finish")
			}
			select {
			case err := <-secondDone:
				if !errors.Is(err, budgetReached) {
					t.Fatalf("second call error=%v want budget rejection", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("second call did not finish")
			}
			if provider.completeCalls.Load()+provider.streamCalls.Load() != 1 {
				t.Fatalf("provider calls: complete=%d stream=%d; want one", provider.completeCalls.Load(), provider.streamCalls.Load())
			}
		})
	}
}

func TestNilUsageDatabaseNotifiesTaskObserver(t *testing.T) {
	var observed bool
	var recordErr error
	recorder := WrapWithUsageObserver(
		&admissionLeaseProvider{},
		nil,
		"model",
		"profile",
		"",
		"",
		func() bool { return true },
		func(_ string, err error) {
			observed = true
			recordErr = err
		},
	)

	if _, _, _, err := recorder.Complete(WithTaskID(context.Background(), "task-1"), llm.CompletionRequest{}); err != nil {
		t.Fatalf("Complete() error: %v", err)
	}
	if !observed || recordErr == nil {
		t.Fatalf("usage observer not notified for missing database: observed=%v err=%v", observed, recordErr)
	}
}
