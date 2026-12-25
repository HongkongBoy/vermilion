package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Candidate IDs are local to the review queue. They are never exploration node IDs.
type FindingCandidate struct {
	ID             int64                  `json:"candidate_id,string"`
	Status         string                 `json:"status"`
	Worker         string                 `json:"worker"`
	IntentID       int64                  `json:"intent_id,string"`
	Summary        string                 `json:"summary"`
	Severity       string                 `json:"severity"`
	DedupeKey      string                 `json:"dedupe_key"`
	RootCauseKey   string                 `json:"root_cause_key"`
	SimilarID      int64                  `json:"similar_candidate_id,string,omitempty"`
	ExistingNodeID int64                  `json:"existing_finding_node_id,string,omitempty"`
	NodeID         int64                  `json:"finding_node_id,string,omitempty"`
	FindingID      int64                  `json:"finding_id,string,omitempty"`
	Action         string                 `json:"review_action,omitempty"`
	Reviewer       string                 `json:"reviewed_by,omitempty"`
	Reason         string                 `json:"reject_reason,omitempty"`
	UpdatedAt      time.Time              `json:"updated_at"`
	CheckStatus    string                 `json:"evidence_check_status"`
	TrafficCount   int                    `json:"traffic_count"`
	Detail         *RecordFindingInput    `json:"submission,omitempty"`
	Refs           []TrafficRef           `json:"traffic_refs,omitempty"`
	CheckedQuotes  []FindingEvidenceQuote `json:"checked_quotes,omitempty"`
	CheckNote      string                 `json:"evidence_check_note,omitempty"`
	Changed        bool                   `json:"changed"`
}

// Keep the original quotes for audit, including those outside the checker's limits.
type CandidateEvidence struct {
	Prepared     []PreparedTrafficEvidence
	Quotes       []FindingEvidenceQuote
	Status, Note string
}

type PrepareCandidateEvidence func(context.Context, []TrafficRef, []FindingEvidenceQuote) (CandidateEvidence, error)

func candidateSubmissionID(in RecordFindingInput, refs []TrafficRef) (string, error) {
	raw, err := json.Marshal(struct {
		Input RecordFindingInput
		Refs  []TrafficRef
	}{in, refs})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func (s *ExplorationStore) SubmitFindingCandidate(ctx context.Context, in RecordFindingInput, refs []TrafficRef) (*FindingCandidate, error) {
	in.ExplorationID = s.expID
	return s.db.SubmitFindingCandidate(ctx, in, refs, nil)
}

// Check retries before reading the capture store. The original capture may have
// expired since the first commit, but the pinned evidence remains available.
func (d *DB) SubmitFindingCandidate(ctx context.Context, in RecordFindingInput, refs []TrafficRef, prepare PrepareCandidateEvidence) (out *FindingCandidate, err error) {
	if in.TaskID <= 0 || in.ExplorationID <= 0 {
		return nil, errors.New("候选需要任务上下文")
	}
	refs, err = NormalizeTrafficRefs(refs)
	if err != nil {
		return nil, err
	}
	in.EvidenceCheckStatus, in.EvidenceCheckNote = "", ""
	if len(in.EvidenceQuotes) == 0 {
		in.EvidenceQuotes = nil
	}
	if len(in.AssetIDs) == 0 {
		in.AssetIDs = nil
	}
	in.TargetEndpoint, err = normalizeFindingTargetEndpoint(in.TargetEndpoint)
	if err != nil {
		return nil, err
	}
	key, err := candidateSubmissionID(in, refs)
	if err != nil {
		return nil, err
	}
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := LockTaskEvidenceTx(tx, in.TaskID); err != nil {
			return err
		}
		var id int64
		err := tx.QueryRow(`SELECT id FROM finding_candidates WHERE task_id=$1 AND exploration_id=$2 AND submission_id=$3`, in.TaskID, in.ExplorationID, key).Scan(&id)
		if err == nil {
			out, err = candidateTx(tx, in.ExplorationID, id, false)
			return err
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err := validateFindingInputTx(tx, &in); err != nil {
			return err
		}
		var status string
		if err := tx.QueryRow("SELECT status FROM tasks WHERE id=$1", in.TaskID).Scan(&status); err != nil {
			return err
		}
		if IsTerminal(status) || IsTaskStopState(status) {
			return errors.New("任务已结束，无法新增候选")
		}
		identity, err := findingIdentityForInput(tx, in.TargetEndpoint, in)
		if err != nil {
			return err
		}
		evidence := CandidateEvidence{Quotes: in.EvidenceQuotes, Status: EvidenceCheckNotAssessed}
		if prepare != nil {
			evidence, err = prepare(ctx, refs, in.EvidenceQuotes)
			if err != nil {
				return err
			}
		} else if len(refs) > 0 {
			return errors.New("流量证据存储不可用，未登记候选")
		}
		if len(evidence.Prepared) != len(refs) {
			return ErrEvidenceNotFound
		}
		payload, err := json.Marshal(in)
		if err != nil {
			return err
		}
		rawRefs, err := json.Marshal(refs)
		if err != nil {
			return err
		}
		quotes, err := json.Marshal(evidence.Quotes)
		if err != nil {
			return err
		}
		if err = tx.QueryRow(`INSERT INTO finding_candidates(task_id,exploration_id,intent_id,worker,submission_id,dedupe_key,root_cause_key,
payload,traffic_refs,checked_quotes,check_status,check_note) VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::jsonb,$10::jsonb,$11,$12) RETURNING id`,
			in.TaskID, in.ExplorationID, in.IntentID, in.Worker, key, identity.Key, identity.RootCauseKey, string(payload), string(rawRefs), string(quotes), evidence.Status, evidence.Note).Scan(&id); err != nil {
			return err
		}
		positions := make(map[string]int, len(refs))
		for i, ref := range refs {
			positions[ref.TrafficID] = i
		}
		for _, item := range evidence.Prepared {
			position, ok := positions[item.Snapshot.SourceTrafficID]
			if !ok {
				return ErrEvidenceNotFound
			}
			if err = InsertEvidenceSnapshotTx(tx, item.Snapshot); err != nil {
				return err
			}
			if _, err = tx.Exec("UPDATE traffic_evidence_snapshots SET unreferenced_at=NULL WHERE id=$1", item.Snapshot.ID); err != nil {
				return err
			}
			if _, err = tx.Exec("INSERT INTO finding_candidate_traffic(candidate_id,snapshot_id,position) VALUES($1,$2,$3)", id, item.Snapshot.ID, position); err != nil {
				return err
			}
		}
		out, err = candidateTx(tx, in.ExplorationID, id, false)
		if err == nil {
			out.Changed = true
		}
		return err
	})
	return out, err
}

// Hints are recomputed on read. Only the locked formal write decides whether
// two submissions actually merge, including when another review races this one.
const candidateColumns = `c.id,c.status,c.worker,c.intent_id,left(c.payload->>'Summary',240),c.payload->>'Severity',
c.dedupe_key,c.root_cause_key,
COALESCE((SELECT x.id FROM finding_candidates x WHERE x.task_id=c.task_id AND x.id<>c.id AND x.status='pending'
 AND x.dedupe_key=c.dedupe_key AND c.dedupe_key<>'' AND (c.root_cause_key='' OR x.root_cause_key='' OR x.root_cause_key=c.root_cause_key) ORDER BY x.id LIMIT 1),0),
COALESCE((SELECT n.id FROM exploration_nodes n JOIN findings f ON f.node_id=n.id AND f.task_id=c.task_id
 WHERE n.exploration_id=c.exploration_id AND n.kind='finding' AND c.dedupe_key<>'' AND n.payload->'finding_identity'->>'key'=c.dedupe_key
 AND (c.root_cause_key='' OR COALESCE(n.payload->'finding_identity'->>'root_cause_key','') IN ('',c.root_cause_key)) ORDER BY n.id LIMIT 1),0),
COALESCE(c.finding_node_id,0),COALESCE(c.finding_id,0),c.review_action,c.reviewed_by,c.reject_reason,c.updated_at,
c.check_status,jsonb_array_length(c.traffic_refs)`

func scanCandidate(row interface{ Scan(...any) error }, detail bool) (*FindingCandidate, error) {
	var c FindingCandidate
	fields := []any{&c.ID, &c.Status, &c.Worker, &c.IntentID, &c.Summary, &c.Severity, &c.DedupeKey, &c.RootCauseKey, &c.SimilarID, &c.ExistingNodeID, &c.NodeID, &c.FindingID, &c.Action, &c.Reviewer, &c.Reason, &c.UpdatedAt, &c.CheckStatus, &c.TrafficCount}
	var payload, refs, quotes []byte
	if detail {
		fields = append(fields, &payload, &refs, &quotes, &c.CheckNote)
	}
	if err := row.Scan(fields...); err != nil {
		return nil, err
	}
	if detail {
		c.Detail = &RecordFindingInput{}
		if err := json.Unmarshal(payload, c.Detail); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(refs, &c.Refs); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(quotes, &c.CheckedQuotes); err != nil {
			return nil, err
		}
	}
	return &c, nil
}

func candidateTx(tx *sql.Tx, expID, id int64, detail bool) (*FindingCandidate, error) {
	cols := candidateColumns
	if detail {
		cols += ",c.payload,c.traffic_refs,c.checked_quotes,c.check_note"
	}
	return scanCandidate(tx.QueryRow("SELECT "+cols+" FROM finding_candidates c WHERE exploration_id=$1 AND id=$2 FOR UPDATE OF c", expID, id), detail)
}

func (s *ExplorationStore) PendingFindingCandidates(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM finding_candidates WHERE exploration_id=$1 AND status='pending'", s.expID).Scan(&n)
	return n, err
}

func (s *ExplorationStore) FindingCandidates(ctx context.Context, status string, id, after int64) ([]*FindingCandidate, error) {
	cols := candidateColumns
	if id > 0 {
		cols += ",c.payload,c.traffic_refs,c.checked_quotes,c.check_note"
		status = ""
		after = 0
	} else {
		switch status {
		case "":
			status = "pending"
		case "pending", "accepted", "merged", "rejected":
		default:
			return nil, errors.New("无效候选状态")
		}
	}
	rows, err := s.db.QueryContext(ctx, "SELECT "+cols+` FROM finding_candidates c WHERE c.exploration_id=$1
 AND ($2='' OR c.status=$2) AND ($3::bigint=0 OR c.id=$3) AND c.id>$4 ORDER BY c.id LIMIT 20`, s.expID, status, id, after)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []*FindingCandidate{}
	for rows.Next() {
		c, err := scanCandidate(rows, id > 0)
		if err != nil {
			return nil, err
		}
		result = append(result, c)
	}
	return result, rows.Err()
}

func candidateEvidenceTx(tx *sql.Tx, c *FindingCandidate) ([]PreparedTrafficEvidence, error) {
	rows, err := tx.Query(`SELECT b.position,to_jsonb(s) FROM finding_candidate_traffic b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.candidate_id=$1 ORDER BY b.position`, c.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var prepared []PreparedTrafficEvidence
	for rows.Next() {
		var pos int
		var raw []byte
		if err := rows.Scan(&pos, &raw); err != nil {
			return nil, err
		}
		if pos != len(prepared) || pos >= len(c.Refs) {
			return nil, ErrEvidenceNotFound
		}
		item := PreparedTrafficEvidence{Ref: c.Refs[pos]}
		if err := json.Unmarshal(raw, &item.Snapshot); err != nil {
			return nil, err
		}
		if item.Snapshot.SourceTrafficID != item.Ref.TrafficID {
			return nil, ErrEvidenceNotFound
		}
		prepared = append(prepared, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(prepared) != len(c.Refs) {
		return nil, ErrEvidenceNotFound
	}
	return prepared, nil
}

type CandidateReview struct {
	ID     int64
	Action string
	NodeID int64
	Reason string
}

func (r CandidateReview) valid() bool {
	if r.ID <= 0 {
		return false
	}
	switch r.Action {
	case "accept":
		return r.NodeID == 0 && r.Reason == ""
	case "merge":
		return r.NodeID > 0 && r.Reason == ""
	case "reject":
		switch r.Reason {
		case "insufficient_evidence", "false_positive", "out_of_scope", "needs_rework":
			return r.NodeID == 0
		}
	}
	return false
}

func (s *ExplorationStore) ReviewFindingCandidate(ctx context.Context, r CandidateReview) (out *FindingCandidate, err error) {
	if !r.valid() {
		return nil, errors.New("无效审核操作、主发现节点或驳回原因")
	}
	taskID, err := s.TaskID()
	if err != nil {
		return nil, err
	}
	if taskID <= 0 {
		return nil, errors.New("审核需要任务上下文")
	}
	err = s.db.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := LockTaskEvidenceTx(tx, taskID); err != nil {
			return err
		}
		c, err := candidateTx(tx, s.expID, r.ID, true)
		if err != nil {
			return err
		}
		in := *c.Detail
		if in.TaskID != taskID || in.ExplorationID != s.expID || in.Worker != c.Worker || in.IntentID != c.IntentID {
			return errors.New("候选来源与任务不匹配")
		}
		if c.Status != "pending" {
			if r.Action != c.Action || r.Reason != c.Reason || (r.Action == "merge" && r.NodeID != c.NodeID) {
				return errors.New("候选已终审，不能更改审核结论")
			}
			out, err = candidateTx(tx, s.expID, c.ID, false)
			return err
		}
		var paused bool
		var taskStatus string
		if err = tx.QueryRow(`SELECT paused,status FROM tasks WHERE id=$1`, taskID).Scan(&paused, &taskStatus); err != nil {
			return err
		}
		if paused || taskStatus == "paused" || IsTerminal(taskStatus) || IsTaskStopState(taskStatus) {
			return errors.New("任务已暂停或结束，无法审核")
		}
		status := "rejected"
		var nodeID, findingID any
		if r.Action != "reject" {
			if err := validateFindingInputTx(tx, &in); err != nil {
				return err
			}
			if len(c.CheckedQuotes) == len(in.EvidenceQuotes) {
				in.EvidenceQuotes = c.CheckedQuotes
			}
			in.EvidenceCheckStatus, in.EvidenceCheckNote = c.CheckStatus, c.CheckNote
			prepared, err := candidateEvidenceTx(tx, c)
			if err != nil {
				return err
			}
			identity, err := findingIdentityForInput(tx, in.TargetEndpoint, in)
			if err != nil {
				return err
			}
			if identity.Key != c.DedupeKey || identity.RootCauseKey != c.RootCauseKey {
				return errors.New("候选端点或根因已变化，请复核来源")
			}
			in.EvidenceHintID, in.UnboundRefs = 0, nil
			var f *RecordedFinding
			if r.Action == "merge" {
				targetFindingID, payload, err := loadMergeTargetTx(tx, s.expID, taskID, r.NodeID, identity)
				if err != nil {
					return err
				}
				f, err = mergeFindingTx(tx, r.NodeID, targetFindingID, payload, in, identity, prepared)
				if err != nil {
					return err
				}
				if !f.Merged || f.NodeID != r.NodeID || f.FindingID != targetFindingID {
					return errors.New("主发现已变化，请重新审核")
				}
				nodeID, findingID = f.NodeID, f.FindingID
				status = "merged"
			} else {
				f, err = recordValidatedFindingTx(ctx, tx, in, prepared, identity)
				if err != nil {
					return err
				}
				nodeID, findingID = f.NodeID, f.FindingID
				status = "merged"
				if !f.Merged {
					status = "accepted"
					if err := queueAcceptedFindingTx(ctx, tx, taskID, f); err != nil {
						return err
					}
				}
			}
		}
		if _, err = tx.Exec(`UPDATE finding_candidates SET status=$2,finding_node_id=$3,finding_id=$4,review_action=$5,reviewed_by='planner',reject_reason=$6,updated_at=clock_timestamp() WHERE id=$1 AND status='pending'`, c.ID, status, nodeID, findingID, r.Action, r.Reason); err != nil {
			return err
		}
		out, err = candidateTx(tx, s.expID, c.ID, false)
		if err == nil {
			out.Changed = true
		}
		return err
	})
	return out, err
}

// loadMergeTargetTx verifies a planner-selected main finding is still compatible
// with the candidate. Any compatible finding in the task is accepted, not only
// the first one findDuplicateFindingTx would pick.
func loadMergeTargetTx(tx *sql.Tx, explorationID, taskID, nodeID int64, identity findingIdentity) (int64, map[string]any, error) {
	invalid := errors.New("合并目标必须是当前任务同端点、同家族且根因兼容的主发现节点")
	if identity.Key == "" {
		return 0, nil, invalid
	}
	var findingID int64
	var rawPayload []byte
	err := tx.QueryRow(`SELECT f.id, n.payload FROM exploration_nodes n JOIN findings f ON f.node_id=n.id AND f.task_id=$3
WHERE n.exploration_id=$1 AND n.id=$2 AND n.kind='finding'`, explorationID, nodeID, taskID).Scan(&findingID, &rawPayload)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, invalid
	}
	if err != nil {
		return 0, nil, err
	}
	payload := map[string]any{}
	decoder := json.NewDecoder(strings.NewReader(string(rawPayload)))
	decoder.UseNumber()
	if err := decoder.Decode(&payload); err != nil {
		return 0, nil, err
	}
	var existing findingIdentity
	if rawIdentity, ok := payload["finding_identity"]; ok {
		encoded, err := json.Marshal(rawIdentity)
		if err != nil {
			return 0, nil, err
		}
		if err := json.Unmarshal(encoded, &existing); err != nil {
			return 0, nil, err
		}
	}
	if existing.Key != identity.Key || (existing.RootCauseKey != "" && identity.RootCauseKey != "" && existing.RootCauseKey != identity.RootCauseKey) {
		return 0, nil, invalid
	}
	return findingID, payload, nil
}

// The legacy tool subscription still controls enablement. A committed review,
// never a model tool transcript or a scheduler cursor, is the dispatch source.
func queueAcceptedFindingTx(ctx context.Context, tx *sql.Tx, taskID int64, f *RecordedFinding) error {
	rows, err := tx.QueryContext(ctx, `SELECT `+triggerCols+` FROM agent_triggers WHERE enabled AND lower(agent_key)='reporter' AND (on_tool_call OR on_finding) ORDER BY on_tool_call DESC,id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var toolTrigger, findingTrigger *AgentTrigger
	for rows.Next() {
		tr, err := scanTrigger(rows)
		if err != nil {
			return err
		}
		if tr.OnToolCall {
			for _, name := range tr.ToolNames {
				if strings.EqualFold(name, "report_finding") && toolTrigger == nil {
					toolTrigger = tr
					break
				}
			}
		}
		if tr.OnFinding && findingTrigger == nil {
			findingTrigger = tr
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	var trigger *AgentTrigger
	var message string
	if toolTrigger != nil {
		trigger, message = toolTrigger, toolTrigger.ToolCallMessage
	} else if findingTrigger != nil {
		trigger, message = findingTrigger, findingTrigger.FindingMessage
	}
	if trigger == nil {
		return nil
	}
	message += fmt.Sprintf("\n\n【Planner 已接受正式发现】任务 #%d。仅为下列正式发现撰写报告。\nfinding recorded: %d\n{\"finding_id\":\"%d\",\"finding_node_id\":\"%d\"}", taskID, f.NodeID, f.FindingID, f.NodeID)
	_, err = tx.ExecContext(ctx, `INSERT INTO agent_trigger_dispatches(trigger_id,dedupe_key,agent_key,title,message,task_id,mergeable,task_desc,task_goal)
SELECT $1,$2,$3,$4,$5,id,true,description,goal FROM tasks WHERE id=$6 ON CONFLICT(trigger_id,dedupe_key) DO NOTHING`,
		trigger.ID, fmt.Sprintf("finding:%d", f.NodeID), trigger.AgentKey, fmt.Sprintf("正式发现 · task#%d", taskID), message, taskID)
	return err
}
