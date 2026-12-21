package db

import (
	"context"
	"encoding/json"
	"time"
)

// software_audit.go：软件安全审计批次（software_audit_runs 表）的读写。
// 全量 MobSF 报告落 data 目录文件（report_path），表里只存摘要（summary）+ 评分。

// SoftwareAuditRun 是 software_audit_runs 的一行。
type SoftwareAuditRun struct {
	ID            int64           `json:"id"`
	TaskID        int64           `json:"task_id"`
	FileName      string          `json:"file_name"`
	FileType      string          `json:"file_type"`
	FileHash      string          `json:"file_hash"`
	MobsfHash     string          `json:"mobsf_hash"`
	Status        string          `json:"status"`
	SecurityScore *float64        `json:"security_score,omitempty"`
	CVSS          *float64        `json:"cvss,omitempty"`
	ReportPath    string          `json:"report_path,omitempty"`
	Summary       json.RawMessage `json:"summary,omitempty"`
	Error         string          `json:"error,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
}

func (d *DB) CreateSoftwareAuditRun(ctx context.Context, run SoftwareAuditRun) (int64, error) {
	var id int64
	err := d.QueryRowContext(ctx, `
INSERT INTO software_audit_runs(task_id,file_name,file_type,file_hash,status)
VALUES($1,$2,$3,$4,$5) RETURNING id`,
		run.TaskID, run.FileName, run.FileType, run.FileHash, run.Status).Scan(&id)
	return id, err
}

func (d *DB) FailSoftwareAuditRun(ctx context.Context, id int64, reason string) error {
	_, err := d.ExecContext(ctx, `
UPDATE software_audit_runs SET status='failed', error=$2, updated_at=now() WHERE id=$1`, id, reason)
	return err
}

func (d *DB) CompleteSoftwareAuditRun(ctx context.Context, run SoftwareAuditRun) error {
	_, err := d.ExecContext(ctx, `
UPDATE software_audit_runs
SET mobsf_hash=$2, status='done', security_score=$3, cvss=$4, report_path=$5, summary=$6::jsonb, updated_at=now()
WHERE id=$1`, run.ID, run.MobsfHash, run.SecurityScore, run.CVSS, run.ReportPath, string(run.Summary))
	return err
}

func (d *DB) GetSoftwareAuditRun(ctx context.Context, taskID, id int64) (*SoftwareAuditRun, error) {
	var run SoftwareAuditRun
	var score, cvss *float64
	var summary []byte
	err := d.QueryRowContext(ctx, `
SELECT id,task_id,file_name,file_type,file_hash,mobsf_hash,status,security_score,cvss,report_path,summary,error,created_at
FROM software_audit_runs WHERE id=$1 AND task_id=$2`, id, taskID).Scan(
		&run.ID, &run.TaskID, &run.FileName, &run.FileType, &run.FileHash, &run.MobsfHash, &run.Status,
		&score, &cvss, &run.ReportPath, &summary, &run.Error, &run.CreatedAt)
	if err != nil {
		return nil, err
	}
	run.SecurityScore = score
	run.CVSS = cvss
	run.Summary = json.RawMessage(summary)
	return &run, nil
}

// ListSoftwareAuditRuns 返回某任务的软件审计批次（按时间倒序）。
func (d *DB) ListSoftwareAuditRuns(ctx context.Context, taskID int64) ([]SoftwareAuditRun, error) {
	rows, err := d.QueryContext(ctx, `
SELECT id,task_id,file_name,file_type,file_hash,mobsf_hash,status,security_score,cvss,report_path,summary,error,created_at
FROM software_audit_runs WHERE task_id=$1 ORDER BY id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SoftwareAuditRun{}
	for rows.Next() {
		var run SoftwareAuditRun
		var score, cvss *float64
		var summary []byte
		if err := rows.Scan(&run.ID, &run.TaskID, &run.FileName, &run.FileType, &run.FileHash, &run.MobsfHash, &run.Status,
			&score, &cvss, &run.ReportPath, &summary, &run.Error, &run.CreatedAt); err != nil {
			return nil, err
		}
		run.SecurityScore = score
		run.CVSS = cvss
		run.Summary = json.RawMessage(summary)
		out = append(out, run)
	}
	return out, rows.Err()
}