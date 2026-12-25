package db

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func candidateFixture(t *testing.T) (*DB, *ExplorationStore, RecordFindingInput) {
	t.Helper()
	d, assets, _ := testSetup(t)
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Error(err)
		}
	})
	task, err := d.CreateTask("候选审核", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.DeleteTask(task.ID); err != nil {
			t.Error(err)
		}
	})
	id, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{TaskID: task.ID, URL: fmt.Sprintf("https://candidate-%x.invalid:9443", time.Now().UnixNano())})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := assets.DeleteByIDs([]int64{id}); err != nil {
			t.Error(err)
		}
	})
	s := d.Exploration(task.ExplorationID)
	intent, err := s.AddIntent(map[string]any{"summary": "fixture"}, 1, []int64{id}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	return d, s, RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, IntentID: intent, Worker: "first", Summary: "fixture", VulnClass: "fixture", Severity: "low", Evidence: "original text", RootCauseKey: "one", AssetIDs: []int64{id}, TargetEndpoint: &FindingTargetEndpoint{AssetID: id, Port: 9443, Scheme: "https"}}
}

func TestFindingCandidateConcurrentRetryAndAcceptance(t *testing.T) {
	d, s, in := candidateFixture(t)
	ctx := t.Context()
	for range 2 {
		tr, err := d.CreateTrigger(&AgentTrigger{AgentKey: "reporter", Enabled: true, OnToolCall: true, OnFinding: true, ToolNames: []string{"report_finding"}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := d.DeleteTrigger(tr.ID); err != nil {
				t.Error(err)
			}
		})
	}
	var wg sync.WaitGroup
	results := make(chan *FindingCandidate, 12)
	for i := range 12 {
		wg.Go(func() {
			v := in
			if i%2 != 0 {
				v.Worker = "second"
				v.Evidence = "additional text"
				v.Counterevidence = "counter text"
			}
			c, err := s.SubmitFindingCandidate(ctx, v, nil)
			if err != nil {
				t.Error(err)
				return
			}
			results <- c
		})
	}
	wg.Wait()
	close(results)
	created := 0
	ids := map[int64]bool{}
	for c := range results {
		if c.Changed {
			created++
		}
		ids[c.ID] = true
		if c.DedupeKey == "" || c.Status != "pending" || c.FindingID != 0 {
			t.Error("invalid candidate")
		}
	}
	if created != 2 || len(ids) != 2 {
		t.Fatalf("created=%d unique=%d", created, len(ids))
	}
	counts := func(want int) {
		t.Helper()
		var n, f, q int
		if err := d.QueryRow(`SELECT (SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='finding'),
(SELECT count(*) FROM findings WHERE task_id=$2),(SELECT count(*) FROM agent_trigger_dispatches WHERE task_id=$2 AND agent_key='reporter')`, s.ID(), in.TaskID).Scan(&n, &f, &q); err != nil || n != want || f != want || q != want {
			t.Fatalf("nodes=%d findings=%d dispatches=%d err=%v", n, f, q, err)
		}
	}
	counts(0)
	for id := range ids {
		for range 4 {
			wg.Go(func() {
				c, err := s.ReviewFindingCandidate(ctx, CandidateReview{ID: id, Action: "accept"})
				if err != nil || c == nil || c.FindingID <= 0 || c.Reviewer != "planner" {
					t.Error("concurrent accept", err)
				}
			})
		}
	}
	wg.Wait()
	counts(1)
	var notifications int
	if err := d.QueryRow(`SELECT count(*) FROM notification_events e JOIN findings f ON f.id=e.finding_id WHERE e.kind='finding_created' AND f.task_id=$1`, in.TaskID).Scan(&notifications); err != nil || notifications != 1 {
		t.Fatal("finding notification count", notifications, err)
	}
	accepted, err := s.FindingCandidates(ctx, "accepted", 0, 0)
	if err != nil || len(accepted) != 1 {
		t.Fatal("accepted", err)
	}
	merged, err := s.FindingCandidates(ctx, "merged", 0, 0)
	if err != nil || len(merged) != 1 || merged[0].FindingID != accepted[0].FindingID {
		t.Fatal("merged", err)
	}
	f, err := d.GetFinding(accepted[0].FindingID)
	if err != nil || strings.Count(f.Evidence, in.Evidence) != 1 || strings.Count(f.Evidence, "additional text") != 1 || strings.Count(f.Counterevidence, "counter text") != 1 {
		t.Fatal("lost or repeated evidence", err)
	}
	if c, err := s.SubmitFindingCandidate(ctx, in, nil); err != nil || c.Changed || !ids[c.ID] || c.Status == "pending" {
		t.Fatal("terminal replay", err)
	}
	if _, err := s.ReviewFindingCandidate(ctx, CandidateReview{ID: merged[0].ID, Action: "reject", Reason: "false_positive"}); err == nil {
		t.Fatal("terminal state overwritten")
	}
	counts(1)
}

func TestFindingCandidateReviewLifecycle(t *testing.T) {
	d, s, in := candidateFixture(t)
	ctx := t.Context()
	submit := func(in RecordFindingInput) *FindingCandidate {
		t.Helper()
		c, err := s.SubmitFindingCandidate(ctx, in, nil)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	first := submit(in)
	if err := d.SetPaused(in.TaskID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReviewFindingCandidate(ctx, CandidateReview{ID: first.ID, Action: "accept"}); err == nil {
		t.Fatal("paused review")
	}
	if err := d.SetPaused(in.TaskID, false); err != nil {
		t.Fatal(err)
	}
	// A fresh pool must be able to resume the queue without any in-memory wake.
	reopened, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	s = reopened.Exploration(in.ExplorationID)
	if n, err := s.PendingFindingCandidates(ctx); err != nil || n != 1 {
		t.Fatal("pending after resume", err)
	}
	if won, err := d.SetTerminalStatusGuarded(in.TaskID, "done"); err != nil || won {
		t.Fatal("premature done", err)
	}
	other, err := d.CreateTask("other", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(other.ID)
	if _, err := d.Exploration(other.ExplorationID).ReviewFindingCandidate(ctx, CandidateReview{ID: first.ID, Action: "accept"}); err == nil {
		t.Fatal("cross-task accept")
	}
	one, err := s.ReviewFindingCandidate(ctx, CandidateReview{ID: first.ID, Action: "accept"})
	if err != nil || one.Status != "accepted" {
		t.Fatal("accept", err)
	}
	in.Worker = "supplement"
	in.RootCauseKey = ""
	in.Evidence = "new text"
	another := submit(in)
	if another.ExistingNodeID != one.NodeID {
		t.Fatal("compatible root not matched")
	}
	for _, r := range []CandidateReview{{ID: another.ID, Action: "merge", NodeID: one.NodeID + 1}, {ID: another.ID, Action: "merge"}, {ID: another.ID, Action: "reject", Reason: "unknown"}, {ID: another.ID, Action: "override"}} {
		if _, err := s.ReviewFindingCandidate(ctx, r); err == nil {
			t.Fatal("invalid review")
		}
	}
	for _, change := range []bool{true, false} {
		m, err := s.ReviewFindingCandidate(ctx, CandidateReview{ID: another.ID, Action: "merge", NodeID: one.NodeID})
		if err != nil || m.Status != "merged" || m.Changed != change {
			t.Fatal("merge", err)
		}
	}
	in.RootCauseKey = "two"
	separate := submit(in)
	if separate.ExistingNodeID != 0 {
		t.Fatal("different root matched")
	}
	if _, err := s.ReviewFindingCandidate(ctx, CandidateReview{ID: separate.ID, Action: "merge", NodeID: one.NodeID}); err == nil {
		t.Fatal("merged different roots")
	}
	two, err := s.ReviewFindingCandidate(ctx, CandidateReview{ID: separate.ID, Action: "accept"})
	if err != nil || two.Status != "accepted" || two.FindingID == one.FindingID {
		t.Fatal("different root lost", err)
	}
	in.Evidence = "unconfirmed"
	last := submit(in)
	for _, change := range []bool{true, false} {
		r, err := s.ReviewFindingCandidate(ctx, CandidateReview{ID: last.ID, Action: "reject", Reason: "needs_rework"})
		if err != nil || r.Status != "rejected" || r.Reason != "needs_rework" || r.Changed != change || r.FindingID != 0 {
			t.Fatal("reject", err)
		}
	}
	if _, err := s.ReviewFindingCandidate(ctx, CandidateReview{ID: last.ID, Action: "accept"}); err == nil {
		t.Fatal("accepted rejection")
	}
	if nodes, err := s.ListByKind(KindFinding, 100); err != nil || len(nodes) != 2 {
		t.Fatal("unexpected formal nodes", err)
	}
	if won, err := d.SetTerminalStatusGuarded(in.TaskID, "done"); err != nil || !won {
		t.Fatal("done", err)
	}
	in.Evidence = "late"
	if _, err := s.SubmitFindingCandidate(ctx, in, nil); err == nil {
		t.Fatal("late submission after done")
	}
}

func TestFindingCandidateExplicitMergeTargetsCompatibleFinding(t *testing.T) {
	d, s, in := candidateFixture(t)
	ctx := t.Context()
	in.RootCauseKey = "root-a"
	firstCandidate, err := s.SubmitFindingCandidate(ctx, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	first, err := s.ReviewFindingCandidate(ctx, CandidateReview{ID: firstCandidate.ID, Action: "accept"})
	if err != nil || first.Status != "accepted" {
		t.Fatal("first accept", err)
	}
	in.RootCauseKey = "root-b"
	in.Evidence = "second root evidence"
	secondCandidate, err := s.SubmitFindingCandidate(ctx, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.ReviewFindingCandidate(ctx, CandidateReview{ID: secondCandidate.ID, Action: "accept"})
	if err != nil || second.Status != "accepted" || second.NodeID == first.NodeID {
		t.Fatal("second accept", err)
	}
	in.RootCauseKey = ""
	in.Evidence = "supplement for second root"
	lastCandidate, err := s.SubmitFindingCandidate(ctx, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	merged, err := s.ReviewFindingCandidate(ctx, CandidateReview{ID: lastCandidate.ID, Action: "merge", NodeID: second.NodeID})
	if err != nil || merged.Status != "merged" || merged.NodeID != second.NodeID || merged.FindingID != second.FindingID {
		t.Fatal("explicit merge to later compatible finding", err)
	}
	got, err := d.GetFinding(second.FindingID)
	if err != nil || !strings.Contains(got.Evidence, "supplement for second root") {
		t.Fatal("merge target lost evidence", err)
	}
	other, err := d.GetFinding(first.FindingID)
	if err != nil || strings.Contains(other.Evidence, "supplement for second root") {
		t.Fatal("merge went to first compatible finding", err)
	}
}

func TestFindingCandidateAcceptanceRechecksEndpoint(t *testing.T) {
	for _, path := range []string{"accept", "automatic", "merge"} {
		t.Run(path, func(t *testing.T) {
			d, s, in := candidateFixture(t)
			ctx := t.Context()
			review := CandidateReview{Action: "accept"}
			var nodeID int64
			if path != "accept" {
				original, err := s.RecordFinding(ctx, in)
				if err != nil {
					t.Fatal(err)
				}
				nodeID = original.NodeID
				if path == "merge" {
					review.Action = "merge"
					review.NodeID = nodeID
				}
				in.Evidence = "additional evidence"
				in.Counterevidence = "new counterevidence"
			}
			c, err := s.SubmitFindingCandidate(ctx, in, nil)
			if err != nil {
				t.Fatal(err)
			}
			review.ID = c.ID
			ep := in.TargetEndpoint
			if _, err := d.RecordAndAvoidTaskTargetHoneypot(TaskTargetHoneypotInput{TaskID: in.TaskID, AssetID: ep.AssetID, Port: ep.Port, Scheme: ep.Scheme, Source: "detector", Signal: "interaction_trap", Confidence: "high"}); err != nil {
				t.Fatal(err)
			}
			snapshot := func() string {
				t.Helper()
				var value string
				if err := d.QueryRow(`SELECT COALESCE(jsonb_agg(jsonb_build_array(f,n.payload,b))::text,'[]') FROM findings f JOIN exploration_nodes n ON n.id=f.node_id LEFT JOIN finding_traffic_bindings b ON b.finding_id=f.id WHERE f.task_id=$1`, in.TaskID).Scan(&value); err != nil {
					t.Fatal(err)
				}
				return value
			}
			before := snapshot()
			if _, err = s.ReviewFindingCandidate(ctx, review); !errors.Is(err, ErrFindingTargetHoneypotAvoided) {
				t.Fatal("stale approval", err)
			}
			if snapshot() != before {
				t.Fatal("finding or evidence changed after refusal")
			}
			if n, err := s.PendingFindingCandidates(ctx); err != nil || n != 1 {
				t.Fatal("lost pending", err)
			}
			if _, err = s.ReviewFindingCandidate(ctx, CandidateReview{ID: c.ID, Action: "reject", Reason: "out_of_scope"}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestFindingCandidateReportTriggerPreference(t *testing.T) {
	d, s, in := candidateFixture(t)
	ctx := t.Context()
	fallback, err := d.CreateTrigger(&AgentTrigger{AgentKey: "reporter", Enabled: true, OnToolCall: true, OnFinding: true,
		ToolNames: []string{"other_tool"}, ToolCallMessage: "fallback-tool", FindingMessage: "fallback-finding"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.DeleteTrigger(fallback.ID); err != nil {
			t.Error(err)
		}
	})
	preferred, err := d.CreateTrigger(&AgentTrigger{AgentKey: "reporter", Enabled: true, OnToolCall: true,
		ToolNames: []string{"report_finding"}, ToolCallMessage: "preferred-tool"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.DeleteTrigger(preferred.ID); err != nil {
			t.Error(err)
		}
	})
	c, err := s.SubmitFindingCandidate(ctx, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReviewFindingCandidate(ctx, CandidateReview{ID: c.ID, Action: "accept"}); err != nil {
		t.Fatal(err)
	}
	var triggerID int64
	var message string
	if err := d.QueryRow(`SELECT trigger_id,message FROM agent_trigger_dispatches WHERE task_id=$1 AND agent_key='reporter'`, in.TaskID).Scan(&triggerID, &message); err != nil {
		t.Fatal(err)
	}
	if triggerID != preferred.ID || !strings.Contains(message, "preferred-tool") || strings.Contains(message, "fallback-") {
		t.Fatalf("trigger selection did not prefer report_finding tool subscription: trigger=%d message=%q", triggerID, message)
	}
}

func TestFindingCandidateReportDispatchRollback(t *testing.T) {
	d, s, in := candidateFixture(t)
	ctx := t.Context()
	tr, err := d.CreateTrigger(&AgentTrigger{AgentKey: "reporter", Enabled: true, OnToolCall: true, ToolNames: []string{"report_finding"}})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTrigger(tr.ID)
	c, err := s.SubmitFindingCandidate(ctx, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	// An isolated database constraint fails only this fixture's dispatch.
	name := fmt.Sprintf("candidate_queue_failure_%d", in.TaskID)
	if _, err := d.Exec(fmt.Sprintf("ALTER TABLE agent_trigger_dispatches ADD CONSTRAINT %s CHECK (task_id<>%d)", name, in.TaskID)); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := d.Exec("ALTER TABLE agent_trigger_dispatches DROP CONSTRAINT IF EXISTS " + name); err != nil {
			t.Error(err)
		}
	}()
	r := CandidateReview{ID: c.ID, Action: "accept"}
	if _, err := s.ReviewFindingCandidate(ctx, r); err == nil {
		t.Fatal("dispatch failure ignored")
	}
	if n, err := s.PendingFindingCandidates(ctx); err != nil || n != 1 {
		t.Fatal("partial review", err)
	}
	if nodes, err := s.ListByKind(KindFinding, 10); err != nil || len(nodes) != 0 {
		t.Fatal("partial publication", err)
	}
	if _, err := d.Exec("ALTER TABLE agent_trigger_dispatches DROP CONSTRAINT " + name); err != nil {
		t.Fatal(err)
	}
	if result, err := s.ReviewFindingCandidate(ctx, r); err != nil || result.Status != "accepted" {
		t.Fatal("retry", err)
	}
}

func TestCandidateMergeDuringReportReview(t *testing.T) {
	d, s, in := candidateFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	f, err := s.RecordFinding(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	in.Counterevidence = "additional counterevidence"
	in.Evidence = "supplement"
	c, err := s.SubmitFindingCandidate(ctx, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	review := &FindingEvidenceReview{Check: func(ctx context.Context, q []FindingEvidenceQuote, _ []FindingTrafficBinding) ([]FindingEvidenceQuote, string, string) {
		close(entered)
		select {
		case <-release:
		case <-ctx.Done():
		}
		return q, EvidenceCheckNotAssessed, "fixture"
	}}
	done := make(chan error, 2)
	v := int64(0)
	go func() {
		_, err := d.SetFindingReportVersionByNodeIDWithReview(ctx, f.NodeID, "detail", &v, review)
		done <- err
	}()
	select {
	case <-entered:
	case err := <-done:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	go func() {
		_, err := s.ReviewFindingCandidate(ctx, CandidateReview{ID: c.ID, Action: "merge", NodeID: f.NodeID})
		done <- err
	}()
	close(release)
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if _, err = d.SetFindingReportVersionByNodeID(ctx, f.NodeID, "stale", &v); !errors.Is(err, ErrEvidenceConflict) {
		t.Fatal("stale report", err)
	}
	got, err := d.GetFinding(f.FindingID)
	if err != nil || !strings.Contains(got.Counterevidence, in.Counterevidence) || got.Report != "detail" {
		t.Fatal("merge lost", err)
	}
}
