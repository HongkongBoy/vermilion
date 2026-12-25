package db

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

type archiveJSONTestRows struct {
	values [][]byte
	next   int
}

func (r *archiveJSONTestRows) Next() bool {
	if r.next >= len(r.values) {
		return false
	}
	r.next++
	return true
}

func (r *archiveJSONTestRows) Scan(dest ...any) error {
	if len(dest) != 1 || r.next == 0 || r.next > len(r.values) {
		return fmt.Errorf("invalid archive test row scan")
	}
	target, ok := dest[0].(*[]byte)
	if !ok {
		return fmt.Errorf("archive test row destination is %T", dest[0])
	}
	*target = append((*target)[:0], r.values[r.next-1]...)
	return nil
}

func (r *archiveJSONTestRows) Err() error { return nil }

func TestQueryArchiveRowsStreamsJSON(t *testing.T) {
	payload := strings.Repeat("large request/response payload ", 64*1024)
	values := make([][]byte, 2)
	var err error
	values[0], err = json.Marshal(map[string]any{"id": int64(1), "body": payload})
	if err != nil {
		t.Fatal(err)
	}
	values[1], err = json.Marshal(map[string]any{"id": int64(2), "body": "quoted: \"value\"\nline"})
	if err != nil {
		t.Fatal(err)
	}
	raw, count, err := encodeArchiveRows(&archiveJSONTestRows{values: values})
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("row count=%d, want 2", count)
	}
	var rows []struct {
		ID   int64  `json:"id"`
		Body string `json:"body"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("decoded row count=%d, want 2", len(rows))
	}
	if rows[0].ID != 1 || rows[0].Body != payload || rows[1].ID != 2 || rows[1].Body != "quoted: \"value\"\nline" {
		t.Fatal("streamed rows were reordered or truncated")
	}
}

func TestWriteArchiveRowsProducesJSONSequence(t *testing.T) {
	values := [][]byte{
		json.RawMessage(`{"id":1,"body":"first"}`),
		json.RawMessage(`{"id":2,"body":"second\\nline"}`),
	}
	var output bytes.Buffer
	count, err := writeArchiveRows(&archiveJSONTestRows{values: values}, &output)
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("streamed row count=%d, want 2", count)
	}
	decoder := json.NewDecoder(&output)
	for wantID := int64(1); wantID <= 2; wantID++ {
		var row struct {
			ID int64 `json:"id"`
		}
		if err := decoder.Decode(&row); err != nil {
			t.Fatal(err)
		}
		if row.ID != wantID {
			t.Fatalf("streamed row id=%d, want %d", row.ID, wantID)
		}
	}
}

func TestTaskArchiveFormatCompatibility(t *testing.T) {
	for _, version := range []int{TaskArchiveLegacyFormatVersion, 3, TaskArchiveFormatVersion} {
		if !IsTaskArchiveFormatSupported(version) {
			t.Fatalf("archive format %d should be supported", version)
		}
	}
	for _, version := range []int{0, TaskArchiveFormatVersion + 1} {
		if IsTaskArchiveFormatSupported(version) {
			t.Fatalf("archive format %d should be rejected", version)
		}
	}
	invalidSnapshots := []*TaskArchiveSnapshot{
		{FormatVersion: TaskArchiveLegacyFormatVersion, StreamedTables: map[string]string{"llm_records": TaskArchiveLLMRecordsPath}},
		{FormatVersion: TaskArchiveFormatVersion, StreamedTables: map[string]string{"unknown": "database/unknown.ndjson"}},
	}
	for _, snapshot := range invalidSnapshots {
		if _, err := (&DB{}).RestoreTaskArchive(1, snapshot, 0); !errors.Is(err, ErrTaskArchiveFormatMismatch) {
			t.Fatalf("invalid streamed table metadata returned %v", err)
		}
	}
}

func TestTaskArchiveDatabaseRoundTrip(t *testing.T) {
	t.Run("current", func(t *testing.T) { testTaskArchiveDatabaseRoundTrip(t, false) })
	t.Run("legacy", func(t *testing.T) { testTaskArchiveDatabaseRoundTrip(t, true) })
}

func testTaskArchiveDatabaseRoundTrip(t *testing.T, legacy bool) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("archive database roundtrip", "restore exact graph", TaskCreateOptions{
		Name: "cold task", RequirePortExtraction: true, TokenLimit: 12_345, CyberspaceProviderIDs: []string{"shodan", "zoomeye"},
	})
	if err != nil {
		t.Fatal(err)
	}
	constraintStore := d.Exploration(task.ExplorationID)
	if err := constraintStore.SavePortScope(t.Context(), TaskPortScope{State: "restricted", Allow: []string{}, Deny: []string{"1234"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := constraintStore.AddHumanConstraint("deny", "4567", ConstraintTargetPort); err != nil {
		t.Fatal(err)
	}
	var companyID, llmProfileID int64
	if err := d.QueryRow(`INSERT INTO companies(name,nkey) VALUES($1,$2) RETURNING id`,
		fmt.Sprintf("archive-company-%d", task.ID), fmt.Sprintf("archive-company-%d", task.ID)).Scan(&companyID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO llm_profiles(name,format,model) VALUES($1,'openai','archive-model') RETURNING id`,
		fmt.Sprintf("archive-chain-%d", task.ID)).Scan(&llmProfileID); err != nil {
		t.Fatal(err)
	}
	exhaustedAt := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	chainCreatedAt := exhaustedAt.Add(-time.Hour)
	if _, err := d.Exec(`UPDATE tasks SET company_id=$2,llm_profile_id=$3,active_llm_profile_id=$3 WHERE id=$1`, task.ID, companyID, llmProfileID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO task_llm_profiles(task_id,profile_id,position,status,last_error,exhausted_at,created_at,updated_at)
VALUES($1,$2,0,'quota_exhausted','balance exhausted',$3,$4,$3)`, task.ID, llmProfileID, exhaustedAt, chainCreatedAt); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.Exec(`DELETE FROM task_llm_usage_reservations WHERE task_id=$1`, fmt.Sprint(task.ID))
		_, _ = d.Exec(`DELETE FROM llm_usage WHERE task_id=$1 OR exploration_id=$2`, fmt.Sprint(task.ID), task.ExplorationID)
		_, _ = d.Exec(`DELETE FROM skill_usage WHERE task_id=$1 OR exploration_id=$2`, task.ID, task.ExplorationID)
		_, _ = d.Exec(`DELETE FROM tool_usage WHERE task_id=$1 OR exploration_id=$2`, task.ID, task.ExplorationID)
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
		_, _ = d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, llmProfileID)
		_, _ = d.Exec(`DELETE FROM companies WHERE id=$1`, companyID)
	}()
	if _, err := d.Exec(`UPDATE tasks SET paused=true, token_pause_kind='token_usage_unavailable' WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: fmt.Sprintf("archive-%d.example", task.ID), TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	evidenceID, evidenceReviewID := uuid.NewString(), uuid.NewString()
	observation := json.RawMessage(`{"kind":"domain","provider_id":"shodan","status":"no_record"}`)
	if _, err := d.SaveTaskCyberspaceEvidence(t.Context(), task.ID, TaskCyberspaceEvidence{
		ID: evidenceID, AssetID: assetID, Observation: observation,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SaveTaskCyberspaceReview(t.Context(), task.ID, TaskCyberspaceReview{
		ID: evidenceReviewID, Review: json.RawMessage(fmt.Sprintf(`{"evidence_ids":[%q]}`, evidenceID)),
	}, []string{evidenceID}); err != nil {
		t.Fatal(err)
	}
	candidateID := uuid.NewString()
	if err := d.SaveTaskCyberspaceCandidates(t.Context(), task.ID, []TaskCyberspaceCandidate{{
		ID: candidateID, Domain: fmt.Sprintf("candidate-%d.example.net", task.ID),
		Sources: []string{"fofa", "shodan"}, Relation: "subdomain",
		OwnershipEvidence: []string{"same_root_domain"},
		ServiceHints:      []TaskCyberspaceServiceHint{{Source: "fofa", Title: "Synthetic test service", Protocol: "https", Port: "8443", Server: "test-server"}},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := d.UpdateTaskCyberspaceCandidateReviews(t.Context(), task.ID, []TaskCyberspaceCandidateReview{{
		ID: candidateID, Priority: "high", Assessment: "合成归档测试候选。",
	}}); err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	nodeID, err := store.AddNode(KindFact, map[string]any{"summary": "archived fact", "asset_ids": []int64{assetID}}, 1, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Anchor(nodeID, assetID); err != nil {
		t.Fatal(err)
	}
	profileName := fmt.Sprintf("archive-profile-%d", task.ID)
	skillName := fmt.Sprintf("archive-skill-%d", task.ID)
	toolName := fmt.Sprintf("archive-tool-%d", task.ID)
	vulnclass := fmt.Sprintf("archive-vuln-%d", task.ID)
	if err := d.InsertLLMUsage(&LLMUsage{TaskID: fmt.Sprint(task.ID), ExplorationID: task.ExplorationID, Worker: "worker", Model: "test", ProfileName: profileName, InputTokens: 11, OutputTokens: 7}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.BeginTaskLLMUsageReservation(t.Context(), fmt.Sprint(task.ID), 700); err != nil {
		t.Fatal(err)
	}
	if err := d.InsertSkillUsage(&SkillUsage{Skill: skillName, AgentKey: "worker", TaskID: task.ID, ExplorationID: task.ExplorationID, Found: true}); err != nil {
		t.Fatal(err)
	}
	if err := d.InsertToolUsage(&ToolUsage{ToolKey: toolName, AgentKey: "worker", TaskID: task.ID, ExplorationID: task.ExplorationID}); err != nil {
		t.Fatal(err)
	}
	if err := d.InsertLLMRecord(&LLMRecord{
		TaskID: fmt.Sprint(task.ID), Model: "archive-model", SessionID: "archive-session",
		Status: "ok", RawRequest: strings.Repeat("request", 1024), RawResponse: strings.Repeat("response", 1024),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AddFinding(task.ID, nodeID, vulnclass, "archive finding", SeverityCritical, "summary", "evidence", "worker", []int64{assetID}); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil || claimed.ID != archive.ID || claimed.State != Archiving {
		t.Fatalf("claim = %+v, %v", claimed, err)
	}
	var llmRecords bytes.Buffer
	snapshot, err := d.SnapshotTaskArchiveWithLLMRecords(task.ID, &llmRecords)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.StreamedTables["llm_records"] != TaskArchiveLLMRecordsPath || snapshot.DataCounts["llm_records"] != 1 {
		t.Fatalf("unexpected streamed LLM metadata: paths=%v counts=%v", snapshot.StreamedTables, snapshot.DataCounts)
	}
	if rawRowCount(snapshot.Tables["llm_records"]) != 0 {
		t.Fatal("streamed LLM records were also retained in manifest memory")
	}
	if snapshot.DataCounts["assets"] != 1 || snapshot.DataCounts["exploration_nodes"] < 2 {
		t.Fatalf("unexpected snapshot counts: %#v", snapshot.DataCounts)
	}
	if snapshot.DataCounts["task_cyberspace_evidence"] != 1 || snapshot.DataCounts["task_cyberspace_reviews"] != 1 {
		t.Fatal("snapshot omitted evidence or its review")
	}
	if snapshot.DataCounts["task_cyberspace_candidates"] != 1 {
		t.Fatal("snapshot omitted the pending cyberspace candidate")
	}
	if snapshot.DataCounts["task_llm_usage_reservations"] != 1 {
		t.Fatal("snapshot omitted the unconfirmed token reservation")
	}
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/test-task.tar.zst", "abc", 100, 50); err != nil {
		t.Fatal(err)
	}
	if live, err := d.GetTask(task.ID); err != nil || live != nil {
		t.Fatalf("archived task must be hidden, got %+v, %v", live, err)
	}
	if evidence, err := d.TaskCyberspaceEvidence(t.Context(), task.ID, nil); err != nil || len(evidence) != 0 {
		t.Fatalf("hot evidence was not archived: %v", err)
	}
	if reviews, err := d.TaskCyberspaceReviews(t.Context(), task.ID); err != nil || len(reviews) != 0 {
		t.Fatalf("hot reviews were not archived: %v", err)
	}
	var hotCandidates int
	if err := d.QueryRow(`SELECT count(*) FROM task_cyberspace_candidates WHERE task_id=$1`, task.ID).Scan(&hotCandidates); err != nil || hotCandidates != 0 {
		t.Fatalf("hot candidates were not archived: count=%d err=%v", hotCandidates, err)
	}
	var nodes, assets, usage, reservations int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1`, task.ExplorationID).Scan(&nodes); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE id=$1`, assetID).Scan(&assets); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM llm_usage WHERE task_id=$1`, fmt.Sprint(task.ID)).Scan(&usage); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM task_llm_usage_reservations WHERE task_id=$1`, fmt.Sprint(task.ID)).Scan(&reservations); err != nil {
		t.Fatal(err)
	}
	if nodes != 0 || assets != 0 || usage != 0 || reservations != 0 {
		t.Fatalf("hot compaction left nodes=%d assets=%d usage=%d reservations=%d", nodes, assets, usage, reservations)
	}
	ready, err := d.GetTaskArchive(archive.ID)
	if err != nil || ready == nil || ready.State != ArchiveReady {
		t.Fatalf("ready archive = %+v, %v", ready, err)
	}
	var stats map[string]any
	if err := json.Unmarshal(ready.AggregateStats, &stats); err != nil {
		t.Fatal(err)
	}
	if _, ok := stats["tokens"]; !ok {
		t.Fatalf("archive token summary missing: %#v", stats)
	}
	assertArchiveGlobalStats(t, d, profileName, skillName, toolName, vulnclass)
	if _, err := d.Exec(`DELETE FROM companies WHERE id=$1`, companyID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	claimed, err = d.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil || claimed.State != Restoring {
		t.Fatalf("restore claim = %+v, %v", claimed, err)
	}
	archivedTasks, err := decodeArchiveRows(snapshot.Tables["tasks"])
	if err != nil || len(archivedTasks) != 1 {
		t.Fatalf("decode archived task row: rows=%d err=%v", len(archivedTasks), err)
	}
	wantLimit := task.TokenLimit
	wantKind := "token_usage_unavailable"
	if legacy {
		delete(archivedTasks[0], "token_limit")
		delete(archivedTasks[0], "token_pause_kind")
		delete(archivedTasks[0], "token_usage_review_pending")
		wantLimit = 0
		wantKind = ""
		snapshot.Tables["tasks"], err = json.Marshal(archivedTasks)
		if err != nil {
			t.Fatal(err)
		}
	}
	warnings, err := d.RestoreTaskArchiveWithLLMRecords(
		archive.ID, snapshot, int64((10 * time.Minute).Seconds()), bytes.NewReader(llmRecords.Bytes()),
	)
	if err != nil {
		t.Fatal(err)
	}
	warningFound := false
	for _, warning := range warnings {
		if strings.Contains(warning, fmt.Sprintf("任务企业 %d 已删除", companyID)) {
			warningFound = true
		}
	}
	if !warningFound {
		t.Fatalf("missing deleted company warning: %v", warnings)
	}
	live, err := d.GetTask(task.ID)
	if err != nil || live == nil {
		t.Fatalf("restored task = %+v, %v", live, err)
	}
	if live.Name != "cold task" || !live.Paused {
		t.Fatalf("restored task metadata mismatch: %+v", live)
	}
	if live.TokenPauseKind != wantKind {
		t.Fatalf("归档恢复后额度暂停原因=%q，期望 %q", live.TokenPauseKind, wantKind)
	}
	if evidence, err := d.TaskCyberspaceEvidence(t.Context(), task.ID, nil); err != nil || len(evidence) != 1 ||
		evidence[0].ID != evidenceID || evidence[0].AssetID != assetID {
		t.Fatalf("restored evidence did not retain its asset reference: %v", err)
	}
	candidates, candidateCount, err := d.ListTaskCyberspaceCandidates(t.Context(), task.ID, 10, 0)
	if err != nil || candidateCount != 1 || len(candidates) != 1 || candidates[0].ID != candidateID ||
		candidates[0].Priority != "high" || candidates[0].Assessment != "合成归档测试候选。" ||
		len(candidates[0].ServiceHints) != 1 || candidates[0].ServiceHints[0].Port != "8443" {
		t.Fatalf("candidate did not survive archive restore: rows=%+v total=%d err=%v", candidates, candidateCount, err)
	}
	views, more, err := d.TaskCyberspaceCandidateViews(t.Context(), task.ID, 0)
	if err != nil || more || len(views) != 1 || views[0].CollectedAt == nil || views[0].LastReview == nil ||
		views[0].LastReview.RecordedAt == nil || len(views[0].ChangedFields) != 0 ||
		views[0].LastReview.Assessment != "合成归档测试候选。" {
		t.Fatalf("candidate view did not retain review snapshot: rows=%+v more=%t err=%v", views, more, err)
	}
	var reviewInput struct {
		EvidenceIDs []string `json:"evidence_ids"`
	}
	if review, err := d.TaskCyberspaceReview(t.Context(), task.ID, evidenceReviewID); err != nil ||
		json.Unmarshal(review.Review, &reviewInput) != nil || len(reviewInput.EvidenceIDs) != 1 || reviewInput.EvidenceIDs[0] != evidenceID {
		t.Fatalf("restored review did not retain its evidence reference: %v", err)
	}
	var restoredProviders string
	if err := d.QueryRow(`SELECT array_to_json(cyberspace_provider_ids)::text FROM tasks WHERE id=$1`, task.ID).Scan(&restoredProviders); err != nil ||
		restoredProviders != `["shodan","zoomeye"]` {
		t.Fatalf("restored search providers = %q, err=%v", restoredProviders, err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1`, task.ExplorationID).Scan(&nodes); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE id=$1 AND $2=ANY(task_ids)`, assetID, task.ID).Scan(&assets); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM llm_usage WHERE task_id=$1`, fmt.Sprint(task.ID)).Scan(&usage); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM task_llm_usage_reservations WHERE task_id=$1 AND state='uncertain' AND reserved_tokens=700`, fmt.Sprint(task.ID)).Scan(&reservations); err != nil {
		t.Fatal(err)
	}
	if nodes < 2 || assets != 1 || usage != 1 || reservations != 1 {
		t.Fatalf("restore incomplete nodes=%d assets=%d usage=%d reservations=%d", nodes, assets, usage, reservations)
	}
	var restoredRawRequest, restoredRawResponse string
	if err := d.QueryRow(`SELECT COALESCE(raw_request,''),COALESCE(raw_response,'') FROM llm_records WHERE task_id=$1`, fmt.Sprint(task.ID)).
		Scan(&restoredRawRequest, &restoredRawResponse); err != nil {
		t.Fatal(err)
	}
	if restoredRawRequest != strings.Repeat("request", 1024) || restoredRawResponse != strings.Repeat("response", 1024) {
		t.Fatal("restored streamed LLM record body was truncated")
	}
	var restoredCompanyID *int64
	var restoredStatus, restoredError string
	var restoredExhaustedAt, restoredCreatedAt time.Time
	if err := d.QueryRow(`SELECT company_id FROM tasks WHERE id=$1`, task.ID).Scan(&restoredCompanyID); err != nil {
		t.Fatal(err)
	}
	if restoredCompanyID != nil {
		t.Fatalf("deleted legacy company restored as %v", *restoredCompanyID)
	}
	restoredPolicy, err := d.TaskPortPolicy(task.ID)
	if err != nil || restoredPolicy.Allows(1234) || restoredPolicy.Allows(4567) || !restoredPolicy.Allows(80) {
		t.Fatalf("restored port policy: %v %v", restoredPolicy, err)
	}
	if live.TokenLimit != wantLimit {
		t.Fatalf("restored token limit=%d want %d", live.TokenLimit, wantLimit)
	}
	if used, err := d.TaskLLMTokenTotal(fmt.Sprint(task.ID)); err != nil || used != 18 {
		t.Fatalf("restored input + output tokens=%d want 18, err=%v", used, err)
	}
	if err := d.QueryRow(`SELECT status,COALESCE(last_error,''),exhausted_at,created_at FROM task_llm_profiles WHERE task_id=$1 AND profile_id=$2`,
		task.ID, llmProfileID).Scan(&restoredStatus, &restoredError, &restoredExhaustedAt, &restoredCreatedAt); err != nil {
		t.Fatal(err)
	}
	if restoredStatus != "quota_exhausted" || restoredError != "balance exhausted" ||
		!restoredExhaustedAt.Equal(exhaustedAt) || !restoredCreatedAt.Equal(chainCreatedAt) {
		t.Fatalf("LLM chain state/time mismatch: status=%s error=%q exhausted=%s created=%s",
			restoredStatus, restoredError, restoredExhaustedAt, restoredCreatedAt)
	}
	assertArchiveGlobalStats(t, d, profileName, skillName, toolName, vulnclass)
	if err := d.CompleteTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	if item, err := d.GetTaskArchive(archive.ID); err != nil || item != nil {
		t.Fatalf("archive metadata must be consumed: %+v, %v", item, err)
	}
}

func TestTaskArchiveRemapsCyberspaceEvidenceAsset(t *testing.T) {
	evidenceID := uuid.NewString()
	tables := map[string]json.RawMessage{
		"task_cyberspace_evidence": json.RawMessage(fmt.Sprintf(`[{"id":%q,"asset_id":27}]`, evidenceID)),
	}
	remapped, err := remapArchiveAssetReferences(tables, map[int64]int64{27: 42})
	if err != nil {
		t.Fatal(err)
	}
	var evidence []struct {
		ID      string `json:"id"`
		AssetID int64  `json:"asset_id"`
	}
	if err := json.Unmarshal(remapped["task_cyberspace_evidence"], &evidence); err != nil || len(evidence) != 1 ||
		evidence[0].ID != evidenceID || evidence[0].AssetID != 42 {
		t.Fatal("evidence ID must stay stable when its archived asset ID is remapped")
	}
}

func TestTaskArchiveBlockersIgnoreQueuedDependents(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	source, err := d.CreateTaskWithOptions("archive blocker source", "source", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	dependent, err := d.CreateTaskWithOptions("archive blocker dependent", "dependent", TaskCreateOptions{
		SourceTaskIDs: []int64{source.ID},
	})
	if err != nil {
		_ = d.DeleteTask(source.ID)
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id IN ($1,$2)`, source.ID, dependent.ID)
		_ = d.DeleteTask(dependent.ID)
		_ = d.DeleteTask(source.ID)
	}()

	blockers, err := d.TaskArchiveBlockers()
	if err != nil {
		t.Fatal(err)
	}
	if blockers[source.ID] != dependent.ID {
		t.Fatalf("source blocker=%d, want dependent %d", blockers[source.ID], dependent.ID)
	}
	if err := d.SetPaused(dependent.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := d.QueueTaskArchive(dependent.ID); err != nil {
		t.Fatal(err)
	}
	blockers, err = d.TaskArchiveBlockers()
	if err != nil {
		t.Fatal(err)
	}
	if blocker := blockers[source.ID]; blocker != 0 {
		t.Fatalf("queued dependent must not block source, got %d", blocker)
	}
}

func TestRecoverInterruptedArchiveRequiresManualRetry(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("interrupted archive", "must not restart automatically", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	queued, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_archives SET state=$2,phase='snapshot_database',progress=10 WHERE id=$1`, queued.ID, Archiving); err != nil {
		t.Fatal(err)
	}
	if err := d.RecoverTaskArchiveJobs(); err != nil {
		t.Fatal(err)
	}
	recovered, err := d.GetTaskArchive(queued.ID)
	if err != nil {
		t.Fatal(err)
	}
	if recovered == nil || recovered.State != ArchiveFailed || recovered.Phase != "interrupted" || recovered.Error == "" {
		t.Fatalf("recovered archive=%+v, want explicit-retry failure", recovered)
	}
}

func assertArchiveGlobalStats(t *testing.T, d *DB, profileName, skillName, toolName, vulnclass string) {
	t.Helper()
	profiles, err := d.UsageByProfile()
	if err != nil {
		t.Fatal(err)
	}
	matchedProfile := false
	for _, profile := range profiles {
		if profile.ProfileName != profileName {
			continue
		}
		matchedProfile = true
		if profile.Calls != 1 || profile.Tasks != 1 || profile.InputTokens != 11 || profile.OutputTokens != 7 {
			t.Fatalf("archive profile aggregate double-counted or missing: %+v", profile)
		}
	}
	if !matchedProfile {
		t.Fatalf("archive profile aggregate %q missing", profileName)
	}
	skills, err := d.SkillStats()
	if err != nil {
		t.Fatal(err)
	}
	matchedSkill := false
	for _, skill := range skills {
		if skill.Skill == skillName {
			matchedSkill = skill.Calls == 1 && skill.Tasks == 1
		}
	}
	if !matchedSkill {
		t.Fatalf("archive skill aggregate %q missing or double-counted: %+v", skillName, skills)
	}
	tools, err := d.ToolUsageCounts()
	if err != nil {
		t.Fatal(err)
	}
	if tools[toolName] != 1 {
		t.Fatalf("archive tool aggregate %q=%d, want 1", toolName, tools[toolName])
	}
	findings, err := d.FindingStats()
	if err != nil {
		t.Fatal(err)
	}
	foundClass := false
	for _, item := range findings.VulnClasses {
		if item == vulnclass {
			foundClass = true
		}
	}
	if !foundClass {
		t.Fatalf("archive finding class %q missing", vulnclass)
	}
}

func TestTaskArchiveDependentRows(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	exec := func(q string, args ...any) { t.Helper(); _, err := d.Exec(q, args...); must(err) }
	id := func(q string, args ...any) int64 {
		t.Helper()
		var n int64
		must(d.QueryRow(q, args...).Scan(&n))
		return n
	}
	must(d.EnsureLLMRecordsTable())
	must(d.EnsureLLMUsageTable())
	task, err := d.CreateTask("archive dependent rows", "fixture", nil, 0, 0)
	must(err)
	other, err := d.CreateTask("archive shared owner", "fixture", nil, 0, 0)
	must(err)
	defer d.DeleteTask(other.ID)
	defer d.DeleteTask(task.ID)
	defer d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
	asset := func(key string, owner int64) int64 {
		a, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: fmt.Sprintf("%s-%d.example", key, task.ID), TaskID: owner})
		must(err)
		return a
	}
	exclusive, shared := asset("exclusive", task.ID), asset("shared", task.ID)
	asset("shared", other.ID)
	endpoint := map[string]any{"asset_id": exclusive}
	text := fmt.Sprintf("original asset_id=%d", exclusive)
	entry := map[string]any{"target_endpoint": endpoint, "evidence": text}
	node, err := d.Exploration(task.ExplorationID).AddNode(KindFact, map[string]any{"asset_ids": []int64{exclusive}, "target_endpoint": endpoint, "related_endpoints": []any{endpoint}, "merged_evidence": []any{entry}, "merged_evidence_receipts": map[string]any{"key": entry}}, 1, "confirmed", "worker", nil)
	must(err)
	fid, err := d.AddFinding(task.ID, node, "fixture", "history", SeverityCritical, "summary", text, "worker", []int64{exclusive})
	must(err)
	cid := id(`INSERT INTO conversations(agent_key) VALUES('fixture') RETURNING id`)
	exec(`INSERT INTO finding_retests(finding_id,conversation_id,status,verdict,snapshot,evidence,notes,summary,error) VALUES
($1,NULL,'completed','fixed','{"n":1}','first','note','summary',''),
($1,NULL,'failed','inconclusive','{"n":2}','second','','','failure'),
($1,$2,'running','','{"n":3}','third','','','')`, fid, cid)
	exec(`INSERT INTO finding_report_recoveries(finding_id,task_id,node_id,state,attempts,last_error) VALUES($1,$2,$3,'running',2,'prior')`, fid, task.ID, node)
	rule := id(`INSERT INTO task_intercept_rules(task_id,kind,pattern) VALUES($1,'exact_domain','fixture.example') RETURNING id`, task.ID)
	var oldRisk int64
	for i, a := range []int64{exclusive, shared} {
		risk := id(`INSERT INTO task_target_honeypots(task_id,asset_id,source,signal,confidence,status,block_rule_id) VALUES($1,$2,'operator','operator_review','low',$3,$4) RETURNING id`, task.ID, a, []string{"suspected", "resolved"}[i], rule)
		if i == 0 {
			oldRisk = risk
		}
		exec(`INSERT INTO task_target_honeypot_llm_assessments(task_id,risk_id,summary_hash,rule_version,prompt_version,assessment_input,attempt)
SELECT $1,$2,repeat('a',64),'v1','v2','{}',i FROM generate_series(1,2) i`, task.ID, risk)
		exec(`INSERT INTO task_target_honeypot_feature_snapshots(task_id,risk_id,intent_id,feature_version,snapshot_hash,features)
SELECT $1,$2,i,'v1',repeat('b',64),'{"key":1}' FROM generate_series(1,2) i`, task.ID, risk)
		exec(`INSERT INTO task_target_honeypot_operator_reviews(task_id,asset_id,target_port,target_scheme,verdict) VALUES($1,$2,1,'tcp','inconclusive'),($1,$2,1,'tcp','false_positive')`, task.ID, a)
	}
	must(d.SetPaused(task.ID, true))
	job, err := d.QueueTaskArchive(task.ID)
	must(err)
	_, err = d.ClaimTaskArchiveJob(t.Context())
	must(err)
	s, err := d.SnapshotTaskArchive(task.ID)
	must(err)
	// A late retest update can invalidate the package without changing any count.
	exec(`UPDATE finding_retests SET notes='late note' WHERE finding_id=$1 AND status='completed'`, fid)
	if err := d.CompleteTaskArchive(job.ID, s, "fixture", "archive", 1, 1); !errors.Is(err, ErrTaskArchiveState) {
		t.Fatalf("stale snapshot accepted or unexpected error: %v", err)
	}
	if id(`SELECT count(*) FROM finding_retests WHERE finding_id=$1 AND notes='late note'`, fid) != 1 {
		t.Fatal("late retest update lost after rejected archive")
	}
	s, err = d.SnapshotTaskArchive(task.ID)
	must(err)
	for _, q := range archiveDependentQueries(task.ID) {
		s.DataCounts[q.name]++
		if validateArchiveDependents(s) == nil {
			t.Fatal(q.name)
		}
		s.DataCounts[q.name]--
	}
	must(d.CompleteTaskArchive(job.ID, s, "fixture", "archive", 1, 1))
	if id(`SELECT count(*) FROM task_target_honeypots WHERE task_id=$1`, task.ID) != 1 {
		t.Fatal("shared risk lost")
	}
	exec(`DELETE FROM conversations WHERE id=$1`, cid)
	exec(`DELETE FROM task_intercept_rules WHERE id=$1`, rule)
	newAsset := asset("exclusive", other.ID)
	exec(`INSERT INTO task_target_honeypots(id,task_id,asset_id,source,signal,confidence) VALUES($1,$2,$3,'operator','operator_review','low')`, oldRisk, other.ID, shared)
	_, err = d.QueueTaskArchiveRestore(job.ID)
	must(err)
	_, err = d.ClaimTaskArchiveJob(t.Context())
	must(err)
	warnings, err := d.RestoreTaskArchive(job.ID, s, 0)
	must(err)
	if newAsset == exclusive || !strings.Contains(strings.Join(warnings, " "), "复测会话") {
		t.Fatal("missing remap or warning")
	}
	restored, err := d.SnapshotTaskArchive(task.ID)
	must(err)
	for _, q := range archiveDependentQueries(task.ID) {
		if s.DataCounts[q.name] != restored.DataCounts[q.name] {
			t.Fatal(q.name)
		}
	}
	before, err := decodeArchiveRows(s.Tables["finding_retests"])
	must(err)
	after, err := decodeArchiveRows(restored.Tables["finding_retests"])
	must(err)
	for i := range before {
		if i == 2 {
			if after[i]["finished_at"] == nil || after[i]["error"] == "" || after[i]["status"] != "stopped" || after[i]["conversation_id"] != nil {
				t.Fatal("running retest not interrupted")
			}
			for _, key := range []string{"finished_at", "error", "status", "conversation_id"} {
				delete(before[i], key)
				delete(after[i], key)
			}
		}
		if !reflect.DeepEqual(before[i], after[i]) {
			t.Fatalf("retest %d changed", i)
		}
	}
	previous, err := decodeArchiveRows(s.Tables["finding_report_recoveries"])
	must(err)
	current, err := decodeArchiveRows(restored.Tables["finding_report_recoveries"])
	must(err)
	if len(current) != 1 || current[0]["state"] != "pending" || current[0]["next_attempt_at"] == nil {
		t.Fatal("recovery not requeued")
	}
	for _, key := range []string{"state", "next_attempt_at", "updated_at"} {
		delete(previous[0], key)
		delete(current[0], key)
	}
	if !reflect.DeepEqual(previous, current) {
		t.Fatal("recovery data changed")
	}
	if id(`SELECT count(*) FROM task_target_honeypots r JOIN task_target_honeypot_feature_snapshots s ON s.risk_id=r.id JOIN task_target_honeypot_llm_assessments l ON l.risk_id=r.id WHERE r.task_id=$1 AND r.asset_id=$2 AND r.id<>$3 AND r.status='suspected' AND r.block_rule_id IS NULL AND s.features='{"key":1}' AND l.prompt_version='v2'`, task.ID, newAsset, oldRisk) != 4 {
		t.Fatal("risk children remapping")
	}
	if id(`SELECT count(*) FROM task_target_honeypot_operator_reviews WHERE task_id=$1 AND asset_id=$2`, task.ID, newAsset) != 2 {
		t.Fatal("review remapping")
	}
	if id(`SELECT count(*) FROM exploration_nodes WHERE id=$1 AND payload#>>'{asset_ids,0}'=$2 AND payload#>>'{target_endpoint,asset_id}'=$2 AND payload#>>'{related_endpoints,0,asset_id}'=$2 AND payload#>>'{merged_evidence,0,target_endpoint,asset_id}'=$2 AND payload#>>'{merged_evidence_receipts,key,target_endpoint,asset_id}'=$2 AND payload#>>'{merged_evidence,0,evidence}'=$3`, node, fmt.Sprint(newAsset), text) != 1 {
		t.Fatal("structured endpoint remapping")
	}
}
