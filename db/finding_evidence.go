// finding_evidence.go：漏洞证据闭环的数据模型与存储。
// 覆盖结构化 POC/CVSS、复核时间线、操作员证据更新和回收站软删除。
package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

// FindingPOC 是可复现漏洞提交的结构化证据。Script 同时容纳完整复现步骤；
// Filename 仅在提交了持久化脚本时填写。Command/SuccessCriteria/ActualOutput
// 与实际输出共同构成可人工或模型复核的成功判定。
type FindingPOC struct {
	Filename        string `json:"filename"`
	Script          string `json:"script"`
	Command         string `json:"command"`
	SuccessCriteria string `json:"success_criteria"`
	ActualOutput    string `json:"actual_output"`
}

// FindingCVSS 是提交者给出的 CVSS 评分。Score=0 且 Vector 为空表示未评分。
type FindingCVSS struct {
	Score  float64 `json:"score"`
	Vector string  `json:"vector"`
}

const (
	FindingReviewUnreviewed             = "unreviewed"
	FindingReviewAIConfirmed            = "ai_confirmed"
	FindingReviewAINeedsMoreEvidence    = "ai_needs_more_evidence"
	FindingReviewAINotReproducible      = "ai_not_reproducible"
	FindingReviewOperatorConfirmed      = "operator_confirmed"
	FindingReviewOperatorDisputed       = "operator_disputed"
	FindingReviewOperatorNeedsMore      = "operator_needs_more_evidence"
	FindingReviewEvidenceEventSubmitted = "submitted"
)

// FindingReviewEvent 是一条证据/评审时间线记录。ID 使用字符串 JSON，
// 与 finding/candidate 的 ID 风格保持一致，避免前端 number 精度问题。
type FindingReviewEvent struct {
	ID         int64     `json:"id,string"`
	FindingID  int64     `json:"finding_id,string"`
	Source     string    `json:"source"`
	Action     string    `json:"action"`
	Actor      string    `json:"actor"`
	Verdict    string    `json:"verdict,omitempty"`
	Severity   string    `json:"severity,omitempty"`
	CVSSScore  float64   `json:"cvss_score,omitempty"`
	CVSSVector string    `json:"cvss_vector,omitempty"`
	Comment    string    `json:"comment"`
	CreatedAt  time.Time `json:"created_at"`
}

// NormalizeFindingPOC trims every string field. Nil becomes a zero value so
// callers can safely inspect missing submissions without branching.
func NormalizeFindingPOC(in *FindingPOC) FindingPOC {
	if in == nil {
		return FindingPOC{}
	}
	return FindingPOC{
		Filename:        strings.TrimSpace(in.Filename),
		Script:          strings.TrimSpace(in.Script),
		Command:         strings.TrimSpace(in.Command),
		SuccessCriteria: strings.TrimSpace(in.SuccessCriteria),
		ActualOutput:    strings.TrimSpace(in.ActualOutput),
	}
}

// FindingPOCComplete reports whether the four required reproduction elements
// are present. Filename is optional because inline commands/steps are valid.
func FindingPOCComplete(poc FindingPOC) bool {
	poc = NormalizeFindingPOC(&poc)
	return poc.Script != "" && poc.Command != "" && poc.SuccessCriteria != "" && poc.ActualOutput != ""
}

// ValidateFindingPOCForSubmit enforces the new-finding evidence contract.
func ValidateFindingPOCForSubmit(poc *FindingPOC) error {
	p := NormalizeFindingPOC(poc)
	if p.Script == "" {
		return errors.New("poc.script 不能为空：提供可复现脚本或完整复现步骤")
	}
	if p.Command == "" {
		return errors.New("poc.command 不能为空：提供实际执行/发送的复现命令")
	}
	if p.SuccessCriteria == "" {
		return errors.New("poc.success_criteria 不能为空：说明如何判定复现成功")
	}
	if p.ActualOutput == "" {
		return errors.New("poc.actual_output 不能为空：提供本次实际成功输出")
	}
	return nil
}

// NormalizeFindingCVSS validates the score and vector shape. It accepts CVSS
// 4.0 and 3.x base vectors. We do not compute the score from the vector (that
// would require a full CVSS calculator); the submitted score is range-checked
// and the reviewer can independently recommend another value.
func NormalizeFindingCVSS(in *FindingCVSS) (FindingCVSS, error) {
	if in == nil {
		return FindingCVSS{}, errors.New("cvss 不能为空：提供 vector 与 0-10 的 score")
	}
	score := in.Score
	if math.IsNaN(score) || math.IsInf(score, 0) || score < 0 || score > 10 {
		return FindingCVSS{}, errors.New("cvss.score 必须是 0 到 10 之间的数字")
	}
	vector, ok := NormalizeFindingCVSSVector(in.Vector)
	if !ok {
		return FindingCVSS{}, errors.New("cvss.vector 不是有效的 CVSS 4.0 或 3.x 基础向量")
	}
	return FindingCVSS{Score: score, Vector: vector}, nil
}

// NormalizeFindingCVSSVector trims/canonicalizes a vector to uppercase and
// validates the base metric names, order and allowed values. Extra metrics
// after the base (for example CVSS 4.0 Threat/Environmental metrics) are
// accepted if they are well-formed NAME:VALUE pairs.
func NormalizeFindingCVSSVector(raw string) (string, bool) {
	v := strings.ToUpper(strings.TrimSpace(raw))
	if v == "" {
		return "", false
	}
	parts := strings.Split(v, "/")
	if len(parts) < 2 {
		return "", false
	}
	var metrics []string
	switch parts[0] {
	case "CVSS:4.0":
		metrics = []string{"AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"}
	case "CVSS:3.1", "CVSS:3.0":
		metrics = []string{"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
	default:
		return "", false
	}
	if len(parts) < len(metrics)+1 {
		return "", false
	}
	for i, name := range metrics {
		pair := strings.SplitN(parts[i+1], ":", 2)
		if len(pair) != 2 || pair[0] != name || !findingCVSSMetricValueAllowed(parts[0], name, pair[1]) {
			return "", false
		}
	}
	for _, extra := range parts[len(metrics)+1:] {
		pair := strings.SplitN(extra, ":", 2)
		if len(pair) != 2 || pair[0] == "" || pair[1] == "" {
			return "", false
		}
	}
	return strings.Join(parts, "/"), true
}

func findingCVSSMetricValueAllowed(version, name, value string) bool {
	allowed := map[string]map[string]bool{
		"AV": {"N": true, "A": true, "L": true, "P": true},
		"AC": {"L": true, "H": true},
		"AT": {"N": true, "P": true},
		"PR": {"N": true, "L": true, "H": true},
		"UI": {"N": true, "R": true, "P": true, "A": true},
		"VC": {"H": true, "L": true, "N": true},
		"VI": {"H": true, "L": true, "N": true},
		"VA": {"H": true, "L": true, "N": true},
		"SC": {"H": true, "L": true, "N": true},
		"SI": {"H": true, "L": true, "N": true},
		"SA": {"H": true, "L": true, "N": true},
		"S":  {"U": true, "C": true},
		"C":  {"H": true, "L": true, "N": true},
		"I":  {"H": true, "L": true, "N": true},
		"A":  {"H": true, "L": true, "N": true},
	}
	v, ok := allowed[name]
	if !ok {
		return false
	}
	// UI:P/A only exists in CVSS 4.0; CVSS 3.x uses UI:R. Other 4.0-only
	// metrics are already excluded by the base metric list.
	if version != "CVSS:4.0" && name == "UI" && value == "P" {
		return false
	}
	return v[value]
}

// ValidateFindingEvidenceForSubmit is the single entry point used by both the
// report_finding tool and tests when the evidence-v2 switch is enabled.
func ValidateFindingEvidenceForSubmit(poc *FindingPOC, cvss *FindingCVSS) error {
	if err := ValidateFindingPOCForSubmit(poc); err != nil {
		return err
	}
	if _, err := NormalizeFindingCVSS(cvss); err != nil {
		return err
	}
	return nil
}

// POCComplete reports whether this finding row has complete structured POC.
func (f *DBFinding) POCComplete() bool {
	if f == nil {
		return false
	}
	return FindingPOCComplete(FindingPOC{Filename: f.POCFilename, Script: f.POCScript, Command: f.POCCommand, SuccessCriteria: f.POCSuccessCriteria, ActualOutput: f.POCActualOutput})
}

// InsertFindingReviewEventTx appends one timeline event inside an existing
// evidence-lock transaction. It is private to the db package so callers that
// also update evidence can keep event and evidence atomic.
func insertFindingReviewEventTx(tx *sql.Tx, findingID int64, source, action, actor, verdict, severity string, cvss FindingCVSS, comment string) error {
	_, err := tx.Exec(`INSERT INTO finding_review_events
		(finding_id,source,action,actor,verdict,severity,cvss_score,cvss_vector,comment)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		findingID, source, action, actor, verdict, severity, cvss.Score, cvss.Vector, comment)
	return err
}

// RecordFindingReviewEvent records a model/operator review in the timeline and
// moves the finding's review_status accordingly. It does not silently change
// severity or CVSS: suggestions stay in the event until an operator applies
// them explicitly.
func (d *DB) RecordFindingReviewEvent(ctx context.Context, findingID int64, ev FindingReviewEvent, reviewStatus string) (*FindingReviewEvent, error) {
	if findingID <= 0 {
		return nil, errors.New("bad finding id")
	}
	if strings.TrimSpace(ev.Action) == "" {
		return nil, errors.New("review action required")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var deleted sql.NullTime
	if err := tx.QueryRowContext(ctx, `SELECT deleted_at FROM findings WHERE id=$1 FOR UPDATE`, findingID).Scan(&deleted); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrFindingNotFound
		}
		return nil, err
	}
	if deleted.Valid {
		return nil, ErrFindingNotFound
	}
	out := &FindingReviewEvent{
		FindingID: findingID, Source: ev.Source, Action: ev.Action, Actor: ev.Actor,
		Verdict: ev.Verdict, Severity: ev.Severity, CVSSScore: ev.CVSSScore,
		CVSSVector: ev.CVSSVector, Comment: ev.Comment,
	}
	if err := tx.QueryRowContext(ctx, `INSERT INTO finding_review_events
		(finding_id,source,action,actor,verdict,severity,cvss_score,cvss_vector,comment)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id, created_at`,
		findingID, ev.Source, ev.Action, ev.Actor, ev.Verdict, ev.Severity, ev.CVSSScore, ev.CVSSVector, ev.Comment).Scan(&out.ID, &out.CreatedAt); err != nil {
		return nil, err
	}
	if reviewStatus != "" {
		if _, err := tx.ExecContext(ctx, `UPDATE findings
			SET review_status=$2, reviewed_at=now(), reviewed_by=$3 WHERE id=$1`,
			findingID, reviewStatus, ev.Actor); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

// ListFindingReviewEvents returns newest-first timeline rows for the detail UI.
func (d *DB) ListFindingReviewEvents(ctx context.Context, findingID int64) ([]FindingReviewEvent, error) {
	rows, err := d.QueryContext(ctx, `SELECT id,finding_id,source,action,actor,verdict,severity,cvss_score,cvss_vector,comment,created_at
		FROM finding_review_events WHERE finding_id=$1 ORDER BY id DESC LIMIT 200`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FindingReviewEvent{}
	for rows.Next() {
		var ev FindingReviewEvent
		if err := rows.Scan(&ev.ID, &ev.FindingID, &ev.Source, &ev.Action, &ev.Actor, &ev.Verdict, &ev.Severity, &ev.CVSSScore, &ev.CVSSVector, &ev.Comment, &ev.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

// UpdateFindingEvidence changes structured POC/CVSS on a live finding, bumps
// evidence_version so existing reports become stale, mirrors the new evidence
// into the exploration node payload, and records an audit event.
func (d *DB) UpdateFindingEvidence(ctx context.Context, findingID int64, poc *FindingPOC, cvss *FindingCVSS, actor, comment string) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var deleted sql.NullTime
	var nodeID *int64
	var cur FindingPOC
	var curScore float64
	var curVector string
	if err := tx.QueryRowContext(ctx, `SELECT deleted_at,node_id,poc_filename,poc_script,poc_command,poc_success_criteria,poc_actual_output,cvss_score,cvss_vector
		FROM findings WHERE id=$1 FOR UPDATE`, findingID).Scan(&deleted, &nodeID, &cur.Filename, &cur.Script, &cur.Command, &cur.SuccessCriteria, &cur.ActualOutput, &curScore, &curVector); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrFindingNotFound
		}
		return err
	}
	if deleted.Valid {
		return ErrFindingNotFound
	}
	nextPOC, nextCVSS := cur, FindingCVSS{Score: curScore, Vector: curVector}
	if poc != nil {
		nextPOC = NormalizeFindingPOC(poc)
		if !FindingPOCComplete(nextPOC) {
			return errors.New("POC 不完整：script/command/success_criteria/actual_output 均不能为空")
		}
	}
	if cvss != nil {
		nextCVSS, err = NormalizeFindingCVSS(cvss)
		if err != nil {
			return err
		}
	}
	if poc == nil && cvss == nil {
		return errors.New("没有可更新的证据字段")
	}
	if _, err = tx.ExecContext(ctx, `UPDATE findings SET
		poc_filename=$2,poc_script=$3,poc_command=$4,poc_success_criteria=$5,poc_actual_output=$6,
		cvss_score=$7,cvss_vector=$8,evidence_version=evidence_version+1
		WHERE id=$1`, findingID,
		nextPOC.Filename, nextPOC.Script, nextPOC.Command, nextPOC.SuccessCriteria, nextPOC.ActualOutput,
		nextCVSS.Score, nextCVSS.Vector); err != nil {
		return err
	}
	if nodeID != nil {
		rawEvidence, err := json.Marshal(map[string]any{"poc": nextPOC, "cvss": nextCVSS})
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE exploration_nodes SET
			payload = jsonb_set(jsonb_set(payload, '{poc}', ($2::jsonb)->'poc', true), '{cvss}', ($2::jsonb)->'cvss', true)
			WHERE id=$1`, *nodeID, string(rawEvidence)); err != nil {
			return err
		}
	}
	if strings.TrimSpace(comment) == "" {
		comment = "更新了 POC / CVSS"
	}
	if err := insertFindingReviewEventTx(tx, findingID, "operator", "evidence_updated", actor, "", "", nextCVSS, comment); err != nil {
		return err
	}
	return tx.Commit()
}

// TrashFinding soft-deletes one finding. It is idempotent: an already-trashed
// row returns 1 without adding a duplicate timeline event.
func (d *DB) TrashFinding(ctx context.Context, findingID int64, actor string) (int64, error) {
	if findingID <= 0 {
		return 0, errors.New("bad finding id")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var deleted sql.NullTime
	if err := tx.QueryRowContext(ctx, `SELECT deleted_at FROM findings WHERE id=$1 FOR UPDATE`, findingID).Scan(&deleted); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil
		}
		return 0, err
	}
	if deleted.Valid {
		return 1, nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET deleted_at=now(),deleted_by=$2 WHERE id=$1`, findingID, actor); err != nil {
		return 0, err
	}
	if err := insertFindingReviewEventTx(tx, findingID, "operator", "trashed", actor, "", "", FindingCVSS{}, "移入回收站"); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return 1, nil
}

// TrashFindingsByFilter soft-deletes every live finding matching the filter.
// The same where clause is used by the event insert and update so a concurrent
// write cannot leave an audit event for a row that was not trashed.
func (d *DB) TrashFindingsByFilter(f FindingFilter, actor string) (int64, error) {
	scoped, err := d.applyAssetScope(f)
	if err != nil {
		return 0, err
	}
	where, args := scoped.where()
	args = append(args, actor)
	actorPlaceholder := len(args)
	tx, err := d.BeginTx(context.Background(), nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	// The helper where() already includes f.deleted_at IS NULL, so only live
	// rows receive both the trashed event and the timestamp.
	eventSQL := fmt.Sprintf(`INSERT INTO finding_review_events(finding_id,source,action,actor,comment)
		SELECT f.id,'operator','trashed',$%d,'移入回收站'
		FROM findings f LEFT JOIN tasks t ON f.task_id=t.id%s`, actorPlaceholder, where)
	if _, err = tx.ExecContext(context.Background(), eventSQL, args...); err != nil {
		return 0, err
	}
	var res sql.Result
	updateSQL := fmt.Sprintf(`UPDATE findings f SET deleted_at=now(),deleted_by=$%d
		WHERE f.id IN (SELECT f.id FROM findings f LEFT JOIN tasks t ON f.task_id=t.id%s)`, actorPlaceholder, where)
	if res, err = tx.ExecContext(context.Background(), updateSQL, args...); err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return n, nil
}

// RestoreFinding brings a trashed finding back into the live lists. It is
// idempotent and records a timeline event only on an actual transition.
func (d *DB) RestoreFinding(ctx context.Context, findingID int64, actor string) (int64, error) {
	if findingID <= 0 {
		return 0, errors.New("bad finding id")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var deleted sql.NullTime
	if err := tx.QueryRowContext(ctx, `SELECT deleted_at FROM findings WHERE id=$1 FOR UPDATE`, findingID).Scan(&deleted); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil
		}
		return 0, err
	}
	if !deleted.Valid {
		return 1, nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET deleted_at=NULL,deleted_by='' WHERE id=$1`, findingID); err != nil {
		return 0, err
	}
	if err := insertFindingReviewEventTx(tx, findingID, "operator", "restored", actor, "", "", FindingCVSS{}, "从回收站恢复"); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return 1, nil
}

// ListTrashFindingsPage returns trashed findings (newest deleted first) and the
// total count for the recycle-bin page.
func (d *DB) ListTrashFindingsPage(page, pageSize int) ([]*DBFinding, int, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 20
	}
	var total int
	if err := d.QueryRow(`SELECT COUNT(*) FROM findings WHERE deleted_at IS NOT NULL`).Scan(&total); err != nil {
		return nil, 0, err
	}
	if total == 0 || page > (total-1)/pageSize+1 {
		return []*DBFinding{}, total, nil
	}
	rows, err := d.Query(`SELECT `+findingSelectCols+`
		FROM findings f LEFT JOIN tasks t ON f.task_id=t.id
		WHERE f.deleted_at IS NOT NULL
		ORDER BY f.deleted_at DESC, f.id DESC LIMIT $1 OFFSET $2`, pageSize, (page-1)*pageSize)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out, err := scanFindings(rows)
	return out, total, err
}
