package db

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestFindingEvidenceValidation(t *testing.T) {
	validPOC := &FindingPOC{
		Filename: "repro.py", Script: "print('proof')", Command: "python repro.py",
		SuccessCriteria: "输出包含 proof", ActualOutput: "proof",
	}
	validCVSS := &FindingCVSS{Score: 8.1, Vector: "cvss:3.1/av:n/ac:l/pr:n/ui:n/s:c/c:h/i:l/a:n"}
	if err := ValidateFindingEvidenceForSubmit(validPOC, validCVSS); err != nil {
		t.Fatalf("valid evidence rejected: %v", err)
	}
	normalized, err := NormalizeFindingCVSS(validCVSS)
	if err != nil || normalized.Vector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N" {
		t.Fatalf("normalized CVSS=%+v err=%v", normalized, err)
	}
	cvss4, err := NormalizeFindingCVSS(&FindingCVSS{Score: 9.8, Vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"})
	if err != nil || !strings.HasPrefix(cvss4.Vector, "CVSS:4.0/") {
		t.Fatalf("CVSS 4.0 rejected: %+v err=%v", cvss4, err)
	}
	if _, err := NormalizeFindingCVSS(&FindingCVSS{Score: 8.1, Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L"}); err == nil {
		t.Fatal("short CVSS vector accepted")
	}
	if _, err := NormalizeFindingCVSS(&FindingCVSS{Score: 10.1, Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N"}); err == nil {
		t.Fatal("out-of-range CVSS score accepted")
	}

	for _, mutate := range []func(*FindingPOC){
		func(p *FindingPOC) { p.Script = "  " },
		func(p *FindingPOC) { p.Command = "" },
		func(p *FindingPOC) { p.SuccessCriteria = "" },
		func(p *FindingPOC) { p.ActualOutput = "" },
	} {
		poc := *validPOC
		mutate(&poc)
		if err := ValidateFindingPOCForSubmit(&poc); err == nil {
			t.Errorf("incomplete POC accepted: %+v", poc)
		}
	}
	if !FindingPOCComplete(*validPOC) {
		t.Fatal("complete POC reported incomplete")
	}
	if FindingPOCComplete(FindingPOC{Script: "x"}) {
		t.Fatal("incomplete POC reported complete")
	}
}

func evidenceTestDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func TestFindingEvidenceArchiveDefaults(t *testing.T) {
	tables := map[string]json.RawMessage{
		"findings": json.RawMessage(`[{"id":1,"severity":"high","cvss_score":7.2,"cvss_vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}]`),
	}
	if err := fillFindingEvidenceArchiveDefaults(tables); err != nil {
		t.Fatal(err)
	}
	var rows []map[string]any
	if err := json.Unmarshal(tables["findings"], &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows=%d", len(rows))
	}
	row := rows[0]
	if row["original_severity"] != "high" || row["original_cvss_score"] != 7.2 ||
		row["original_cvss_vector"] != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" {
		t.Fatalf("original evidence not backfilled: %+v", row)
	}
	if row["review_status"] != "unreviewed" {
		t.Fatalf("review status default=%v", row["review_status"])
	}
	if _, ok := row["poc_script"]; !ok {
		t.Fatal("poc_script default missing")
	}

	current := map[string]json.RawMessage{
		"findings": json.RawMessage(`[{"id":2,"severity":"critical","poc_script":"id","cvss_score":9.8,"cvss_vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H","original_severity":"high","original_cvss_score":8.1,"original_cvss_vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N","review_status":"operator_confirmed"}]`),
	}
	if err := fillFindingEvidenceArchiveDefaults(current); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(current["findings"], &rows); err != nil {
		t.Fatal(err)
	}
	if rows[0]["poc_script"] != "id" || rows[0]["original_severity"] != "high" || rows[0]["review_status"] != "operator_confirmed" {
		t.Fatalf("current archive evidence was overwritten: %+v", rows[0])
	}
}

func TestFindingEvidenceRecycleBinAndReviewTimeline(t *testing.T) {
	d := evidenceTestDB(t)
	class := fmt.Sprintf("evidence-v2-test-%d", time.Now().UnixNano())
	f1, err := d.AddFinding(0, 0, class, "证据测试一", "high", "summary1", "evidence1", "test-worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	f2, err := d.AddFinding(0, 0, class, "证据测试二", "medium", "summary2", "evidence2", "test-worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFinding(f1)
		_, _ = d.DeleteFinding(f2)
	})
	if err := d.UpdateFindingEvidence(t.Context(), f1, &FindingPOC{
		Script: "step1", Command: "curl /proof", SuccessCriteria: "200 + marker", ActualOutput: "marker",
	}, &FindingCVSS{Score: 7.5, Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}, "test", "补充 POC"); err != nil {
		t.Fatalf("update evidence: %v", err)
	}
	got, err := d.GetFinding(f1)
	if err != nil {
		t.Fatal(err)
	}
	if !got.POCComplete() || got.CVSSScore != 7.5 || got.EvidenceVersion != 1 {
		t.Fatalf("evidence not persisted: %+v", got)
	}
	if _, err := d.RecordFindingReviewEvent(context.Background(), f1, FindingReviewEvent{
		Source: "model", Action: "ai_review", Actor: "model:test", Verdict: "confirmed",
		Severity: "high", CVSSScore: 7.5, CVSSVector: got.CVSSVector, Comment: "证据一致",
	}, FindingReviewAIConfirmed); err != nil {
		t.Fatalf("record review: %v", err)
	}
	events, err := d.ListFindingReviewEvents(context.Background(), f1)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) < 2 || events[0].Action != "ai_review" {
		t.Fatalf("review events not recorded: %+v", events)
	}

	activeFilter := FindingFilter{VulnClass: class}
	_, total, err := d.ListFindingsPage(activeFilter, 1, 20)
	if err != nil || total != 2 {
		t.Fatalf("active before trash total=%d err=%v", total, err)
	}
	if n, err := d.TrashFinding(t.Context(), f1, "test"); err != nil || n != 1 {
		t.Fatalf("trash one n=%d err=%v", n, err)
	}
	_, total, _ = d.ListFindingsPage(activeFilter, 1, 20)
	if total != 1 {
		t.Fatalf("active after trash-one total=%d, want 1", total)
	}
	trashed, trashTotal, err := d.ListTrashFindingsPage(1, 100)
	if err != nil || trashTotal < 1 || !containsFinding(trashed, f1) {
		t.Fatalf("trash list did not include finding: total=%d items=%v err=%v", trashTotal, findingIDs(trashed), err)
	}
	if n, err := d.TrashFindingsByFilter(activeFilter, "test"); err != nil || n != 1 {
		t.Fatalf("trash filtered n=%d err=%v", n, err)
	}
	_, total, _ = d.ListFindingsPage(activeFilter, 1, 20)
	if total != 0 {
		t.Fatalf("active after trash-filter total=%d, want 0", total)
	}
	if n, err := d.RestoreFinding(t.Context(), f1, "test"); err != nil || n != 1 {
		t.Fatalf("restore n=%d err=%v", n, err)
	}
	if n, err := d.RestoreFinding(t.Context(), f2, "test"); err != nil || n != 1 {
		t.Fatalf("restore second n=%d err=%v", n, err)
	}
	_, total, _ = d.ListFindingsPage(activeFilter, 1, 20)
	if total != 2 {
		t.Fatalf("active after restore total=%d, want 2", total)
	}
}

func containsFinding(items []*DBFinding, id int64) bool {
	for _, item := range items {
		if item != nil && item.ID == id {
			return true
		}
	}
	return false
}

func findingIDs(items []*DBFinding) []int64 {
	out := make([]int64, 0, len(items))
	for _, item := range items {
		if item != nil {
			out = append(out, item.ID)
		}
	}
	return out
}

func TestReportCenterStoreVersions(t *testing.T) {
	d := evidenceTestDB(t)
	name := fmt.Sprintf("report-center-test-%d", time.Now().UnixNano())
	tpl, err := d.CreateReportCenterTemplate(context.Background(), name, "markdown", "test template", "# {{title}}\n\n## 概述\n\n{{overview}}", []string{"概述"})
	if err != nil {
		t.Fatal(err)
	}
	title := "test report"
	report, err := d.CreateReportCenterReport(context.Background(), ReportCenterCreate{
		TaskName: "test task", Title: title, Kind: "markdown", TemplateID: &tpl.ID, TemplateName: tpl.Name,
		TemplateBody: tpl.Body, RequiredSections: tpl.RequiredSections, Content: "# test report\n\n## 概述\n\nv1", Editor: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteReportCenterReport(context.Background(), report.ID)
		_, _ = d.DeleteReportCenterTemplate(context.Background(), tpl.ID)
	})
	if report.Version != 1 || len(report.Versions) != 1 {
		t.Fatalf("created report versions=%d version=%d", len(report.Versions), report.Version)
	}
	updated, err := d.UpdateReportCenterReport(context.Background(), report.ID, title, "# test report\n\n## 概述\n\nv2", "test", "edit")
	if err != nil {
		t.Fatal(err)
	}
	if updated.Version != 2 || len(updated.Versions) != 2 {
		t.Fatalf("updated report versions=%d version=%d", len(updated.Versions), updated.Version)
	}
	restored, err := d.RestoreReportCenterVersion(context.Background(), report.ID, 1, "test", "restore v1")
	if err != nil {
		t.Fatal(err)
	}
	if restored.Version != 3 || len(restored.Versions) != 3 || !strings.Contains(restored.Content, "v1") {
		t.Fatalf("restored report versions=%d version=%d content=%q", len(restored.Versions), restored.Version, restored.Content)
	}
}
