package db

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

type archiveQuery struct {
	name  string
	query string
	args  []any
}

func archiveDependentQueries(taskID int64) []archiveQuery {
	args := []any{taskID}
	return []archiveQuery{
		{"finding_retests", `SELECT * FROM finding_retests WHERE finding_id IN (SELECT id FROM findings WHERE task_id=$1) ORDER BY id`, args},
		{"finding_report_recoveries", `SELECT * FROM finding_report_recoveries WHERE finding_id IN (SELECT id FROM findings WHERE task_id=$1) ORDER BY finding_id`, args},
		{"task_target_honeypots", `SELECT * FROM task_target_honeypots WHERE task_id=$1 ORDER BY id`, args},
		{"task_target_honeypot_llm_assessments", `SELECT * FROM task_target_honeypot_llm_assessments WHERE risk_id IN (SELECT id FROM task_target_honeypots WHERE task_id=$1) ORDER BY id`, args},
		{"task_target_honeypot_feature_snapshots", `SELECT * FROM task_target_honeypot_feature_snapshots WHERE risk_id IN (SELECT id FROM task_target_honeypots WHERE task_id=$1) ORDER BY id`, args},
		{"task_target_honeypot_operator_reviews", `SELECT * FROM task_target_honeypot_operator_reviews WHERE task_id=$1 ORDER BY id`, args},
	}
}

func validateArchiveDependents(s *TaskArchiveSnapshot) error {
	if s.FormatVersion < 6 {
		return nil
	}
	for _, q := range archiveDependentQueries(s.TaskID) {
		var rows []json.RawMessage
		count, ok := s.DataCounts[q.name]
		if !ok || json.Unmarshal(s.Tables[q.name], &rows) != nil || rows == nil || int64(len(rows)) != count {
			return fmt.Errorf("%w: incomplete %s", ErrTaskArchiveFormatMismatch, q.name)
		}
	}
	return nil
}

// Retests and reviews can change independently of the task workers. Refuse to
// compact a different revision from the one in the checksummed package.
func checkArchiveDependentsTx(tx *sql.Tx, s *TaskArchiveSnapshot) error {
	if _, err := tx.Exec(`SELECT id FROM findings WHERE task_id=$1 FOR UPDATE`, s.TaskID); err != nil {
		return err
	}
	for _, q := range archiveDependentQueries(s.TaskID) {
		raw, _, err := queryArchiveRows(tx, q.query+" FOR UPDATE", s.TaskID)
		if err != nil {
			return fmt.Errorf("check %s: %w", q.name, err)
		}
		var old, current bytes.Buffer
		if err := json.Compact(&old, s.Tables[q.name]); err != nil {
			return err
		}
		if err := json.Compact(&current, raw); err != nil {
			return err
		}
		matches := bytes.Equal(old.Bytes(), current.Bytes())
		if !matches {
			return fmt.Errorf("%w: %s changed during archive", ErrTaskArchiveState, q.name)
		}
	}
	return nil
}

// json_populate_recordset bypasses SQL defaults for absent fields. Old
// releases also added fields without bumping the archive version.
func fillLegacyArchiveDefaults(tables map[string]json.RawMessage) error {
	for table, defaults := range map[string]map[string]any{
		"exploration_nodes":          {"content_version": 0},
		"findings":                   {"evidence_version": 0, "report_evidence_version": 0, "evidence_check_status": "not_assessed", "evidence_check_note": "", "evidence_quotes": []any{}, "counterevidence": ""},
		"side_question_sessions":     {"memory": map[string]any{}},
		"side_question_requests":     {"context_info": map[string]any{}},
		"task_cyberspace_candidates": {"service_hints": []any{}, "related_addresses": []any{}, "dns_evidence": []any{}, "waf_evidence": map[string]any{}, "handling_status": "pending", "handling_reason": "", "execution_mode": "", "result_review_status": "", "result_review_reason": "", "result_review_history": []any{}},
	} {
		rows, err := decodeArchiveRows(tables[table])
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			continue
		}
		for _, row := range rows {
			if row == nil {
				return ErrTaskArchiveFormatMismatch
			}
			for field, value := range defaults {
				if row[field] == nil {
					row[field] = value
				}
			}
		}
		if tables[table], err = json.Marshal(rows); err != nil {
			return err
		}
	}
	return nil
}

// fillFindingEvidenceArchiveDefaults keeps format-6 archives created before the
// evidence-v2 columns restorable. json_populate_recordset would otherwise write
// NULL into the new NOT NULL finding columns. Current archives already contain
// these fields, so this is a no-op for them.
func fillFindingEvidenceArchiveDefaults(tables map[string]json.RawMessage) error {
	raw, ok := tables["findings"]
	if !ok || len(raw) == 0 {
		return nil
	}
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return err
	}
	for _, row := range rows {
		if row == nil {
			return ErrTaskArchiveFormatMismatch
		}
		defaults := map[string]any{
			"poc_filename": "", "poc_script": "", "poc_command": "", "poc_success_criteria": "", "poc_actual_output": "",
			"cvss_score": 0, "cvss_vector": "",
			"original_severity": "", "original_cvss_score": 0, "original_cvss_vector": "",
			"review_status": "unreviewed", "reviewed_by": "", "deleted_by": "",
		}
		for field, value := range defaults {
			if _, exists := row[field]; !exists || row[field] == nil {
				row[field] = value
			}
		}
		if original, _ := row["original_severity"].(string); original == "" {
			if severity, ok := row["severity"].(string); ok {
				row["original_severity"] = severity
			}
		}
		if original, _ := row["original_cvss_vector"].(string); original == "" {
			row["original_cvss_vector"] = row["cvss_vector"]
			row["original_cvss_score"] = row["cvss_score"]
		}
	}
	if tables["findings"], err = json.Marshal(rows); err != nil {
		return err
	}
	return nil
}

func restoreArchiveDependents(tx *sql.Tx, taskID int64, tables map[string]json.RawMessage, assets map[int64]int64, warnings *[]string) error {
	risks := map[int64]int64{}
	now := time.Now().UTC()
	for _, q := range archiveDependentQueries(taskID) {
		rows, err := decodeArchiveRows(tables[q.name])
		if err != nil {
			return err
		}
		for _, row := range rows {
			if owner, _ := jsonInt64(row["task_id"]); q.name != "finding_retests" && owner != taskID {
				return fmt.Errorf("%s outside archived task", q.name)
			}
			switch q.name {
			case "finding_retests", "finding_report_recoveries":
				// Findings retain their original IDs. A conflicting parent aborts
				// the graph insert before we can attach any evidence.
				fid, _ := jsonInt64(row["finding_id"])
				var nodeID sql.NullInt64
				if err := tx.QueryRow(`SELECT node_id FROM findings WHERE id=$1 AND task_id=$2`, fid, taskID).Scan(&nodeID); err != nil {
					return fmt.Errorf("invalid %s parent: %w", q.name, err)
				}
				if q.name == "finding_report_recoveries" {
					if node, _ := jsonInt64(row["node_id"]); !nodeID.Valid || node != nodeID.Int64 {
						return errors.New("archived recovery node mismatch")
					}
					if row["state"] == "running" {
						row["state"] = "pending"
						row["next_attempt_at"] = now
						row["updated_at"] = now
					}
				} else {
					if cid, ok := jsonInt64(row["conversation_id"]); ok {
						var id int64
						err := tx.QueryRow(`SELECT id FROM conversations WHERE id=$1 FOR KEY SHARE`, cid).Scan(&id)
						if errors.Is(err, sql.ErrNoRows) {
							row["conversation_id"] = nil
							*warnings = append(*warnings, fmt.Sprintf("漏洞 %d 的复测会话 %d 已删除，已解除关联", fid, cid))
						} else if err != nil {
							return err
						}
					}
					if row["status"] == "pending" || row["status"] == "running" {
						row["status"] = "stopped"
						row["finished_at"] = now
						msg, _ := row["error"].(string)
						if msg != "" {
							msg += "\n"
						}
						row["error"] = msg + "任务归档中断复测"
					}
				}
			case "task_target_honeypots", "task_target_honeypot_operator_reviews":
				asset, _ := jsonInt64(row["asset_id"])
				if assets[asset] <= 0 {
					return fmt.Errorf("missing archived asset %d", asset)
				}
				row["asset_id"] = assets[asset]
				if rule, ok := jsonInt64(row["block_rule_id"]); ok {
					var id int64
					err := tx.QueryRow(`SELECT id FROM task_intercept_rules WHERE id=$1 AND task_id=$2 FOR KEY SHARE`, rule, taskID).Scan(&id)
					if errors.Is(err, sql.ErrNoRows) {
						row["block_rule_id"] = nil
					} else if err != nil {
						return err
					}
				}
			default:
				old, _ := jsonInt64(row["risk_id"])
				if risks[old] <= 0 {
					return fmt.Errorf("missing archived risk %d", old)
				}
				row["risk_id"] = risks[old]
			}
		}
		if q.name == "finding_retests" || q.name == "finding_report_recoveries" {
			raw, err := json.Marshal(rows)
			if err != nil {
				return err
			}
			if err := insertArchiveRows(tx, q.name, raw); err != nil {
				return fmt.Errorf("restore %s: %w", q.name, err)
			}
			continue
		}
		seen := map[int64]bool{}
		restored := map[int64]bool{}
		for _, row := range rows {
			old, _ := jsonInt64(row["id"])
			if old <= 0 || seen[old] {
				return fmt.Errorf("invalid %s id", q.name)
			}
			seen[old] = true
			id, err := restoreArchiveRiskRow(tx, q.name, row)
			if err != nil {
				return fmt.Errorf("restore %s: %w", q.name, err)
			}
			if restored[id] {
				return fmt.Errorf("%w: duplicate %s destination", ErrTaskArchiveFormatMismatch, q.name)
			}
			restored[id] = true
			if q.name == "task_target_honeypots" {
				risks[old] = id
			}
		}
	}
	return nil
}

// Shared assets keep their rows in the hot store. Reuse an identical row,
// but never overwrite a newer decision or silently lose a conflicting record.
func restoreArchiveRiskRow(tx *sql.Tx, table string, row map[string]any) (int64, error) {
	match := "live.id=src.id"
	switch table {
	case "task_target_honeypots":
		match = "(live.task_id,live.asset_id,live.target_port,live.target_scheme)=(src.task_id,src.asset_id,src.target_port,src.target_scheme)"
	case "task_target_honeypot_llm_assessments", "task_target_honeypot_feature_snapshots", "task_target_honeypot_operator_reviews":
	default:
		return 0, ErrTaskArchiveFormatMismatch
	}
	raw, err := json.Marshal(row)
	if err != nil {
		return 0, err
	}
	var id int64
	// ON DELETE SET NULL also advances updated_at via the update trigger.
	var same bool
	err = tx.QueryRow(`SELECT live.id,(to_jsonb(live)-'id'-'updated_at')=(to_jsonb(src)-'id'-'updated_at')
FROM `+table+` live JOIN json_populate_record(NULL::`+table+`,$1::json) src ON `+match+` FOR UPDATE OF live`, string(raw)).Scan(&id, &same)
	if err == nil {
		if !same {
			return 0, errors.New("conflicting live archive row")
		}
		return id, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	if table == "task_target_honeypots" {
		old, _ := jsonInt64(row["id"])
		var taken bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM task_target_honeypots WHERE id=$1)`, old).Scan(&taken); err != nil {
			return 0, err
		}
		if taken {
			if err := tx.QueryRow(`SELECT nextval(pg_get_serial_sequence('task_target_honeypots','id'))`).Scan(&id); err != nil {
				return 0, err
			}
			row["id"] = id
			if raw, err = json.Marshal(row); err != nil {
				return 0, err
			}
		}
	}
	err = tx.QueryRow(`INSERT INTO `+table+` SELECT * FROM json_populate_record(NULL::`+table+`,$1::json) RETURNING id`, string(raw)).Scan(&id)
	return id, err
}
