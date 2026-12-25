package server

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/wpsec/ARTEX-local/agent"
	"github.com/wpsec/ARTEX-local/db"
)

func TestTriggeredRunContextCarriesTaskRunInfo(t *testing.T) {
	ctx := triggeredRunContext(context.Background(), triggeredRun{taskID: 42, agentKey: "reporter"})
	if ri := agent.RunInfoFrom(ctx); ri.TaskID != 42 {
		t.Fatalf("triggered run lost task attribution: %+v", ri)
	}
	if ri := agent.RunInfoFrom(triggeredRunContext(context.Background(), triggeredRun{agentKey: "reporter"})); ri.TaskID != 0 {
		t.Fatalf("non-task trigger gained task attribution: %+v", ri)
	}
}

func TestFindingCandidateToolSurfaceUpgrade(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	if err := pg.SetSetting("finding_candidate_tool_surface_v1", "false"); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`UPDATE tools SET description=$1 WHERE key='update_finding_report' AND system`, previousFindingReportToolDescriptionV11); err != nil {
		t.Fatal(err)
	}
	s.upgradeFindingCandidateToolSurface()
	current, err := pg.GetTool("update_finding_report")
	if err != nil || current == nil || current.Description != findingReportToolDescription {
		t.Fatal("report tool description was not upgraded", err)
	}
	if v, _, _ := pg.GetSetting("finding_candidate_tool_surface_v1"); v != "true" {
		t.Fatal("migration flag not saved")
	}
}

func TestFindingCandidateWakeAndReportVisibility(t *testing.T) {
	s, fixture, request := trafficEvidenceServer(t)
	pg := s.m.pg
	f, err := pg.GetFinding(fixture.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	id := *f.TaskID
	key := strconv.FormatInt(id, 10)
	task := s.m.ResolveTask(key)
	if err := s.m.SetTaskPaused(key, false); err != nil {
		t.Fatal(err)
	}
	task.drainTriggers()
	for i := 1; i <= 50; i++ {
		task.NotifyFinding(int64(i), agent.CandidateNoticePrefix)
	}
	events := task.drainTriggers()
	if len(events) != 1 || events[0].Kind != "finding_candidate" || events[0].CandidateCount != 50 {
		t.Fatal("candidate burst was not coalesced")
	}
	tr, err := pg.CreateTrigger(&db.AgentTrigger{AgentKey: "reporter", Enabled: true, OnFinding: true, OnToolCall: true, ToolNames: []string{"report_finding", "review_finding_candidate"}})
	if err != nil {
		t.Fatal(err)
	}
	defer pg.DeleteTrigger(tr.ID)
	ctx := t.Context()
	in := db.RecordFindingInput{TaskID: id, ExplorationID: task.ExpID, Summary: "unreviewed-candidate-only", Worker: "source", VulnClass: "fixture", Severity: "low"}
	c, err := task.Store.SubmitFindingCandidate(ctx, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	checkReport := func(pending bool) {
		t.Helper()
		resp := request("GET", "/api/report?task="+key, "")
		body := resp.Body.String()
		if resp.Code != 200 || strings.Contains(body, in.Summary) || strings.Contains(body, "1 条发现候选待审核") != pending {
			t.Fatalf("unexpected task report pending=%t HTTP %d", pending, resp.Code)
		}
	}
	checkReport(true)
	sc := &Scheduler{pg: pg}
	checkQueue := func(want int) {
		t.Helper()
		for _, tool := range []string{"report_finding", "review_finding_candidate"} {
			if _, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Tool: tool, ToolUseID: fmt.Sprintf("candidate-%s-%d", tool, want), Detail: "candidate event"}); err != nil {
				t.Fatal(err)
			}
		}
		sc.fireToolCalls([]*db.AgentTrigger{tr})
		sc.fireFindings([]*db.AgentTrigger{tr})
		var n int
		if err := pg.QueryRow("SELECT count(*) FROM agent_trigger_dispatches WHERE task_id=$1 AND agent_key='reporter'", id).Scan(&n); err != nil || n != want {
			t.Fatalf("queue got=%d want=%d err=%v", n, want, err)
		}
	}
	checkQueue(0)
	if _, err := task.Store.ReviewFindingCandidate(ctx, db.CandidateReview{ID: c.ID, Action: "reject", Reason: "false_positive"}); err != nil {
		t.Fatal(err)
	}
	checkReport(false)
	checkQueue(0)
	in.Summary = "reviewed fixture"
	c, err = task.Store.SubmitFindingCandidate(ctx, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		result, err := task.Store.ReviewFindingCandidate(ctx, db.CandidateReview{ID: c.ID, Action: "accept"})
		if err != nil || result.Status != "accepted" {
			t.Fatal("accept failed", err)
		}
		checkQueue(1)
	}
}

func TestFindingCandidateDeadlineAfterLateSubmission(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	record, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	id := *record.TaskID
	key := strconv.FormatInt(id, 10)
	task := s.m.ResolveTask(key)
	if err := s.m.SetTaskPaused(key, false); err != nil {
		t.Fatal(err)
	}
	c, err := task.Store.SubmitFindingCandidate(t.Context(), db.RecordFindingInput{TaskID: id, Summary: "late fixture", Worker: "fixture"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	status, won, err := s.m.finishAtDeadline(key, true)
	if err != nil || !won || status != "timeout" || s.m.TaskStatus(key) != "timeout" {
		t.Fatal("late candidate left task unsettled", status, won, err)
	}
	rows, err := task.Store.FindingCandidates(t.Context(), "", 0, 0)
	if err != nil || len(rows) != 1 || rows[0].ID != c.ID {
		t.Fatal("late candidate lost", err)
	}
	if _, won, err := s.m.finishAtDeadline(key, true); err != nil || won {
		t.Fatal("deadline replaced terminal status", err)
	}
}
