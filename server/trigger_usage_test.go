package server

import (
	"context"
	"iter"
	"testing"

	"github.com/Autumn-27/norma/llm"
	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/llmrec"
)

type triggerUsageProvider struct{}

func (triggerUsageProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "stop", llm.Usage{InputTokens: 3, OutputTokens: 2}, nil
}

func (triggerUsageProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{}, nil)
	}
}

// A reporter conversation is a task-triggered run but its transcript session is
// conv-<id>; the usage ledger must still attribute its calls to the task and
// agent lane so the task token limit applies.
func TestTriggeredRunContextAttributesUsageToTask(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("test postgres not configured")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	if err := pg.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}

	const taskID = "987654321"
	if _, err := pg.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, taskID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, taskID)
	})

	recorder := llmrec.Wrap(triggerUsageProvider{}, pg, "model", "trigger-profile", "", "", func() bool { return false })
	ctx := triggeredRunContext(context.Background(), triggeredRun{taskID: 987654321, agentKey: "reporter"})
	if _, _, _, err := recorder.Complete(ctx, llm.CompletionRequest{}); err != nil {
		t.Fatalf("Complete() error: %v", err)
	}
	var gotTask, gotWorker string
	if err := pg.QueryRow(`SELECT task_id, COALESCE(worker,'') FROM llm_usage WHERE task_id=$1 ORDER BY id DESC LIMIT 1`, taskID).Scan(&gotTask, &gotWorker); err != nil {
		t.Fatal(err)
	}
	if gotTask != taskID || gotWorker != "reporter" {
		t.Fatalf("llm_usage task=%q worker=%q, want %q reporter", gotTask, gotWorker, taskID)
	}
}
