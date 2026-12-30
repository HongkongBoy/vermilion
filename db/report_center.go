// report_center.go：持久化报告中心的模板、报告与版本存储。
// 模板正文由上层生成/校验，这里只负责 JSON 化必填章节和事务化版本写入。
package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
)

type ReportCenterTemplate struct {
	ID               int64     `json:"id,string"`
	Name             string    `json:"name"`
	Kind             string    `json:"kind"`
	Description      string    `json:"description"`
	Body             string    `json:"body"`
	RequiredSections []string  `json:"required_sections"`
	Builtin          bool      `json:"builtin"`
	BuiltinKey       string    `json:"builtin_key,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

type ReportCenterReportSummary struct {
	ID           int64     `json:"id,string"`
	TaskID       string    `json:"task_id,omitempty"`
	TaskName     string    `json:"task_name"`
	Title        string    `json:"title"`
	Kind         string    `json:"kind"`
	TemplateID   string    `json:"template_id,omitempty"`
	TemplateName string    `json:"template_name"`
	Version      int       `json:"version"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type ReportCenterVersion struct {
	ID        int64     `json:"id,string"`
	ReportID  string    `json:"report_id"`
	Version   int       `json:"version"`
	Title     string    `json:"title"`
	Content   string    `json:"content"`
	Editor    string    `json:"editor"`
	Note      string    `json:"note"`
	CreatedAt time.Time `json:"created_at"`
}

type ReportCenterReport struct {
	ReportCenterReportSummary
	TemplateBody             string                `json:"template_body"`
	TemplateRequiredSections []string              `json:"template_required_sections"`
	Content                  string                `json:"content"`
	Versions                 []ReportCenterVersion `json:"versions"`
}

type ReportCenterCreate struct {
	TaskID           *int64
	TaskName         string
	Title            string
	Kind             string
	TemplateID       *int64
	TemplateName     string
	TemplateBody     string
	RequiredSections []string
	Content          string
	Editor           string
}

func encodeStringList(values []string) string {
	if values == nil {
		values = []string{}
	}
	raw, _ := json.Marshal(values)
	return string(raw)
}

func scanReportCenterTemplate(row interface{ Scan(...any) error }) (*ReportCenterTemplate, error) {
	var t ReportCenterTemplate
	var required []byte
	if err := row.Scan(&t.ID, &t.Name, &t.Kind, &t.Description, &t.BuiltinKey, &t.Body, &required, &t.Builtin, &t.CreatedAt, &t.UpdatedAt); err != nil {
		return nil, err
	}
	_ = json.Unmarshal(required, &t.RequiredSections)
	if t.RequiredSections == nil {
		t.RequiredSections = []string{}
	}
	return &t, nil
}

const reportCenterTemplateCols = `id,name,kind,description,builtin_key,body,required_sections,builtin,created_at,updated_at`

func (d *DB) ListReportCenterTemplates() ([]*ReportCenterTemplate, error) {
	rows, err := d.Query(`SELECT ` + reportCenterTemplateCols + ` FROM report_center_templates ORDER BY builtin DESC, name, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ReportCenterTemplate{}
	for rows.Next() {
		t, err := scanReportCenterTemplate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (d *DB) GetReportCenterTemplate(id int64) (*ReportCenterTemplate, error) {
	t, err := scanReportCenterTemplate(d.QueryRow(`SELECT `+reportCenterTemplateCols+` FROM report_center_templates WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return t, err
}

// InsertReportCenterBuiltinIfAbsent seeds a built-in template by its stable key.
// Existing built-ins are never overwritten, so user edits survive restart.
func (d *DB) InsertReportCenterBuiltinIfAbsent(key, name, kind, description, body string, required []string) (bool, error) {
	res, err := d.Exec(`INSERT INTO report_center_templates(name,kind,description,builtin_key,body,required_sections,builtin)
		VALUES($1,$2,$3,$4,$5,$6::jsonb,TRUE)
		ON CONFLICT (builtin_key) WHERE builtin_key <> '' DO NOTHING`,
		name, kind, description, key, body, encodeStringList(required))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func (d *DB) CreateReportCenterTemplate(ctx context.Context, name, kind, description, body string, required []string) (*ReportCenterTemplate, error) {
	var id int64
	if err := d.QueryRowContext(ctx, `INSERT INTO report_center_templates(name,kind,description,body,required_sections)
		VALUES($1,$2,$3,$4,$5::jsonb) RETURNING id`, name, kind, description, body, encodeStringList(required)).Scan(&id); err != nil {
		return nil, err
	}
	return d.GetReportCenterTemplate(id)
}

func (d *DB) UpdateReportCenterTemplate(ctx context.Context, id int64, name, kind, description, body string, required []string) (*ReportCenterTemplate, error) {
	res, err := d.ExecContext(ctx, `UPDATE report_center_templates
		SET name=$2,kind=$3,description=$4,body=$5,required_sections=$6::jsonb,updated_at=now() WHERE id=$1`,
		id, name, kind, description, body, encodeStringList(required))
	if err != nil {
		return nil, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, nil
	}
	return d.GetReportCenterTemplate(id)
}

func (d *DB) DeleteReportCenterTemplate(ctx context.Context, id int64) (int64, error) {
	res, err := d.ExecContext(ctx, `DELETE FROM report_center_templates WHERE id=$1 AND builtin=FALSE`, id)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// CreateReportCenterReport creates a report and its first immutable snapshot.
func (d *DB) CreateReportCenterReport(ctx context.Context, in ReportCenterCreate) (*ReportCenterReport, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var id int64
	if err := tx.QueryRowContext(ctx, `INSERT INTO report_center_reports
		(task_id,task_name,title,kind,template_id,template_name,template_body,template_required_sections,content,version)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,1) RETURNING id`,
		in.TaskID, in.TaskName, in.Title, in.Kind, in.TemplateID, in.TemplateName, in.TemplateBody,
		encodeStringList(in.RequiredSections), in.Content).Scan(&id); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO report_center_versions(report_id,version,title,content,editor,note)
		VALUES($1,1,$2,$3,$4,$5)`, id, in.Title, in.Content, in.Editor, "创建报告"); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return d.GetReportCenterReport(ctx, id)
}

func (d *DB) ListReportCenterReports(page, pageSize int) ([]ReportCenterReportSummary, int, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 20
	}
	var total int
	if err := d.QueryRow(`SELECT COUNT(*) FROM report_center_reports`).Scan(&total); err != nil {
		return nil, 0, err
	}
	if total == 0 || page > (total-1)/pageSize+1 {
		return []ReportCenterReportSummary{}, total, nil
	}
	rows, err := d.Query(`SELECT id,task_id,task_name,title,kind,template_id,template_name,version,created_at,updated_at
		FROM report_center_reports ORDER BY updated_at DESC,id DESC LIMIT $1 OFFSET $2`, pageSize, (page-1)*pageSize)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []ReportCenterReportSummary{}
	for rows.Next() {
		var s ReportCenterReportSummary
		var taskID, templateID sql.NullInt64
		if err := rows.Scan(&s.ID, &taskID, &s.TaskName, &s.Title, &s.Kind, &templateID, &s.TemplateName, &s.Version, &s.CreatedAt, &s.UpdatedAt); err != nil {
			return nil, 0, err
		}
		if taskID.Valid {
			s.TaskID = strconv.FormatInt(taskID.Int64, 10)
		}
		if templateID.Valid {
			s.TemplateID = strconv.FormatInt(templateID.Int64, 10)
		}
		out = append(out, s)
	}
	return out, total, rows.Err()
}

func (d *DB) GetReportCenterReport(ctx context.Context, id int64) (*ReportCenterReport, error) {
	var r ReportCenterReport
	var taskID, templateID sql.NullInt64
	var required []byte
	err := d.QueryRowContext(ctx, `SELECT id,task_id,task_name,title,kind,template_id,template_name,template_body,template_required_sections,content,version,created_at,updated_at
		FROM report_center_reports WHERE id=$1`, id).Scan(
		&r.ID, &taskID, &r.TaskName, &r.Title, &r.Kind, &templateID, &r.TemplateName, &r.TemplateBody,
		&required, &r.Content, &r.Version, &r.CreatedAt, &r.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if taskID.Valid {
		r.TaskID = strconv.FormatInt(taskID.Int64, 10)
	}
	if templateID.Valid {
		r.TemplateID = strconv.FormatInt(templateID.Int64, 10)
	}
	_ = json.Unmarshal(required, &r.TemplateRequiredSections)
	if r.TemplateRequiredSections == nil {
		r.TemplateRequiredSections = []string{}
	}
	rows, err := d.QueryContext(ctx, `SELECT id,version,title,content,editor,note,created_at
		FROM report_center_versions WHERE report_id=$1 ORDER BY version DESC`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	r.Versions = []ReportCenterVersion{}
	for rows.Next() {
		var v ReportCenterVersion
		v.ReportID = strconv.FormatInt(id, 10)
		if err := rows.Scan(&v.ID, &v.Version, &v.Title, &v.Content, &v.Editor, &v.Note, &v.CreatedAt); err != nil {
			return nil, err
		}
		r.Versions = append(r.Versions, v)
	}
	return &r, rows.Err()
}

func reportCenterAppendVersionTx(ctx context.Context, tx *sql.Tx, reportID int64, currentVersion int, title, content, editor, note string) (int, error) {
	next := currentVersion + 1
	if _, err := tx.ExecContext(ctx, `UPDATE report_center_reports
		SET title=$2,content=$3,version=$4,updated_at=now() WHERE id=$1`, reportID, title, content, next); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO report_center_versions(report_id,version,title,content,editor,note)
		VALUES($1,$2,$3,$4,$5,$6)`, reportID, next, title, content, editor, note); err != nil {
		return 0, err
	}
	return next, nil
}

// UpdateReportCenterReport saves the current report as a new immutable version.
func (d *DB) UpdateReportCenterReport(ctx context.Context, id int64, title, content, editor, note string) (*ReportCenterReport, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var version int
	if err := tx.QueryRowContext(ctx, `SELECT version FROM report_center_reports WHERE id=$1 FOR UPDATE`, id).Scan(&version); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	if strings.TrimSpace(title) == "" {
		var oldTitle string
		if err := tx.QueryRowContext(ctx, `SELECT title FROM report_center_reports WHERE id=$1`, id).Scan(&oldTitle); err != nil {
			return nil, err
		}
		title = oldTitle
	}
	if _, err := reportCenterAppendVersionTx(ctx, tx, id, version, title, content, editor, note); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return d.GetReportCenterReport(ctx, id)
}

// RestoreReportCenterVersion copies an older snapshot into a new current
// version. History is never rewritten or deleted.
func (d *DB) RestoreReportCenterVersion(ctx context.Context, id int64, version int, editor, note string) (*ReportCenterReport, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var current int
	if err := tx.QueryRowContext(ctx, `SELECT version FROM report_center_reports WHERE id=$1 FOR UPDATE`, id).Scan(&current); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	var title, content string
	if err := tx.QueryRowContext(ctx, `SELECT title,content FROM report_center_versions WHERE report_id=$1 AND version=$2`, id, version).Scan(&title, &content); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	if strings.TrimSpace(note) == "" {
		note = "恢复历史版本 v" + strconv.Itoa(version)
	}
	if _, err := reportCenterAppendVersionTx(ctx, tx, id, current, title, content, editor, note); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return d.GetReportCenterReport(ctx, id)
}

func (d *DB) DeleteReportCenterReport(ctx context.Context, id int64) (int64, error) {
	res, err := d.ExecContext(ctx, `DELETE FROM report_center_reports WHERE id=$1`, id)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
