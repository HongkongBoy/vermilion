// finding_traffic_archive.go：任务归档快照中流量证据（traffic_evidence_snapshots）的归档物化与恢复。
// 主要函数/类型：
//   - ArchiveEvidenceSnapshots：从任务归档快照物化流量证据快照列表。
//   - restoreFindingTrafficTx：在事务内恢复流量证据行及其发现绑定。
//   - normalizeArchivedFindingVersions：归一化归档快照中的发现版本字段。
package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

func ArchiveEvidenceSnapshots(snapshot *TaskArchiveSnapshot) ([]TrafficEvidenceSnapshot, error) {
	var out []TrafficEvidenceSnapshot
	if rawRowCount(snapshot.Tables["traffic_evidence_snapshots"]) == 0 {
		return out, nil
	}
	if snapshot.FormatVersion < 3 {
		return nil, ErrTaskArchiveFormatMismatch
	}
	err := json.Unmarshal(snapshot.Tables["traffic_evidence_snapshots"], &out)
	return out, err
}

func restoreFindingTrafficTx(tx *sql.Tx, snapshot *TaskArchiveSnapshot) error {
	snapshots, err := ArchiveEvidenceSnapshots(snapshot)
	if err != nil {
		return err
	}
	allowed := map[string]bool{}
	for _, v := range snapshots {
		if allowed[v.ID] {
			return errors.New("duplicate archived evidence snapshot")
		}
		allowed[v.ID] = true
		if err = InsertEvidenceSnapshotTx(tx, v); err != nil {
			return err
		}
	}
	rows, err := decodeArchiveRows(snapshot.Tables["finding_traffic_bindings"])
	if err != nil {
		return err
	}
	if len(rows) > 0 && snapshot.FormatVersion < 3 {
		return ErrTaskArchiveFormatMismatch
	}
	for _, row := range rows {
		fid, ok := jsonInt64(row["finding_id"])
		if !ok {
			return errors.New("invalid archived evidence finding id")
		}
		sid, _ := row["snapshot_id"].(string)
		role, _ := row["role"].(string)
		if !allowed[sid] || !ValidTrafficRole(role) {
			return errors.New("invalid archived evidence binding")
		}
		var owned bool
		if err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM findings WHERE id=$1 AND task_id=$2)`, fid, snapshot.TaskID).Scan(&owned); err != nil {
			return err
		}
		if !owned {
			return fmt.Errorf("evidence references finding outside archived task: %d", fid)
		}
	}
	if len(rows) > 0 {
		raw, _ := json.Marshal(rows)
		if _, err = tx.Exec(`INSERT INTO finding_traffic_bindings SELECT * FROM json_populate_recordset(NULL::finding_traffic_bindings,$1::json)`, string(raw)); err != nil {
			return err
		}
<<<<<<< ours
		_, err = tx.Exec(`UPDATE traffic_evidence_snapshots s SET unreferenced_at=NULL
WHERE EXISTS (
 SELECT 1 FROM finding_traffic_bindings b JOIN findings f ON f.id=b.finding_id
 WHERE b.snapshot_id=s.id AND f.task_id=$1
)`, snapshot.TaskID)
=======
	}
	bindings, err := decodeArchiveRows(snapshot.Tables["finding_candidate_traffic"])
	if err != nil {
		return err
	}
	for _, row := range bindings {
		id, ok := jsonInt64(row["candidate_id"])
		sid, _ := row["snapshot_id"].(string)
		if !ok || !allowed[sid] {
			return errors.New("invalid archived candidate evidence")
		}
		var owned bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM finding_candidates WHERE id=$1 AND task_id=$2)`, id, snapshot.TaskID).Scan(&owned); err != nil {
			return err
		}
		if !owned {
			return errors.New("candidate outside archived task")
		}
	}
	if err := insertArchiveRows(tx, "finding_candidate_traffic", snapshot.Tables["finding_candidate_traffic"]); err != nil {
		return err
	}
	// A missing or extra binding would otherwise surface only when the Planner
	// reviewed the restored candidate, after the archive had already been consumed.
	var invalid bool
	if err := tx.QueryRow(`SELECT EXISTS(
  SELECT 1 FROM finding_candidates c
  WHERE c.task_id=$1 AND (
    jsonb_array_length(c.traffic_refs) <> (SELECT count(*) FROM finding_candidate_traffic b WHERE b.candidate_id=c.id)
    OR EXISTS (
      SELECT 1 FROM finding_candidate_traffic b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id
      WHERE b.candidate_id=c.id
        AND (b.position >= jsonb_array_length(c.traffic_refs)
             OR c.traffic_refs->b.position->>'traffic_id' IS DISTINCT FROM s.source_traffic_id)
    )
  ))`, snapshot.TaskID).Scan(&invalid); err != nil {
		return err
	}
	if invalid {
		return errors.New("incomplete archived candidate evidence")
	}
	if len(rows) > 0 || len(bindings) > 0 {
		_, err = tx.Exec(`UPDATE traffic_evidence_snapshots s SET unreferenced_at=NULL WHERE EXISTS(SELECT 1 FROM finding_traffic_bindings b WHERE b.snapshot_id=s.id) OR EXISTS(SELECT 1 FROM finding_candidate_traffic b WHERE b.snapshot_id=s.id)`)
>>>>>>> theirs
	}
	return err
}

func remapArchiveEndpoints(payload map[string]any, mapping map[int64]int64) {
	remap := func(value any) {
		endpoint, _ := value.(map[string]any)
		if id, ok := jsonInt64(endpoint["asset_id"]); ok {
			if mapped, exists := mapping[id]; exists {
				endpoint["asset_id"] = mapped
			}
		}
	}
	remap(payload["target_endpoint"])
	related, _ := payload["related_endpoints"].([]any)
	for _, endpoint := range related {
		remap(endpoint)
	}
	merged, _ := payload["merged_evidence"].([]any)
	for _, item := range merged {
		entry, _ := item.(map[string]any)
		remap(entry["target_endpoint"])
	}
	receipts, _ := payload["merged_evidence_receipts"].(map[string]any)
	for _, item := range receipts {
		entry, _ := item.(map[string]any)
		remap(entry["target_endpoint"])
	}
}

// Remap only structured IDs. Original free-text evidence must survive a restore verbatim.
func restoreCandidatesTx(tx *sql.Tx, snapshot *TaskArchiveSnapshot, expID int64, mapping map[int64]int64) error {
	rows, err := decodeArchiveRows(snapshot.Tables["finding_candidates"])
	if err != nil || len(rows) == 0 {
		return err
	}
	for _, row := range rows {
		task, _ := jsonInt64(row["task_id"])
		exp, _ := jsonInt64(row["exploration_id"])
		if task != snapshot.TaskID || exp != expID {
			return errors.New("candidate outside archived task")
		}
		var in RecordFindingInput
		var refs []TrafficRef
		raw, err := json.Marshal(row["payload"])
		if err != nil {
			return err
		}
		if err = json.Unmarshal(raw, &in); err != nil {
			return err
		}
		intent, _ := jsonInt64(row["intent_id"])
		if in.TaskID != task || in.ExplorationID != exp || in.IntentID != intent || in.Worker != row["worker"] {
			return errors.New("invalid archived candidate source")
		}
		raw, err = json.Marshal(row["traffic_refs"])
		if err != nil {
			return err
		}
		if err = json.Unmarshal(raw, &refs); err != nil {
			return err
		}
		key, err := candidateSubmissionID(in, refs)
		if err != nil {
			return err
		}
		if key != row["submission_id"] {
			return errors.New("invalid archived candidate submission")
		}
		for i, id := range in.AssetIDs {
			if mapped, ok := mapping[id]; ok {
				in.AssetIDs[i] = mapped
			}
		}
		if in.TargetEndpoint != nil {
			if mapped, ok := mapping[in.TargetEndpoint.AssetID]; ok {
				in.TargetEndpoint.AssetID = mapped
			}
		}
		row["payload"] = in
		row["submission_id"], err = candidateSubmissionID(in, refs)
		if err != nil {
			return err
		}
	}
	raw, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	return insertArchiveRows(tx, "finding_candidates", raw)
}
