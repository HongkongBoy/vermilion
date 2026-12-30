// report_center.go：模板化报告中心。报告从任务下正式的 findings 自动生成，
// 模板决定版式，创建时保存模板快照，保存编辑会追加不可变版本。
package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"vermilion/db"
)

const (
	reportCenterBuiltinMarkdownKey = "vermilion-standard-pentest-markdown"
	reportCenterBuiltinHTMLKey     = "vermilion-standard-pentest-html"
	reportCenterOperator           = "operator"
)

var reportCenterStandardSections = []string{"概述", "测试范围", "漏洞详情", "修复建议"}

var reportCenterStandardMarkdownTemplate = `# {{title}}

> 报告任务：#{{task_id}} · {{task_name}}
> 生成时间：{{generated_at}} · 模板：{{template_name}}

## 概述

{{overview}}

## 测试范围

{{scope}}

## 漏洞汇总

{{summary}}

## 漏洞详情

{{findings}}

## 修复建议

{{remediation}}

## 附录

{{appendix}}
`

var reportCenterStandardHTMLTemplate = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{title}}</title>
<style>
:root { color-scheme: light; --ink:#17212b; --muted:#667085; --line:#d8dee6; --accent:#a33a2b; --soft:#f6f7f9; }
* { box-sizing: border-box; }
body { margin:0; color:var(--ink); background:#fff; font:15px/1.65 -apple-system,BlinkMacSystemFont,"Segoe UI","Microsoft YaHei",sans-serif; }
main { max-width: 1000px; margin: 0 auto; padding: 42px 34px 64px; }
header { max-width:1000px; margin:0 auto; padding:36px 34px 18px; border-bottom:4px solid var(--accent); }
header h1 { margin:0 0 8px; font-size:30px; line-height:1.25; }
.meta { margin:0; color:var(--muted); font-size:13px; }
h2 { margin:34px 0 12px; padding-bottom:8px; border-bottom:1px solid var(--line); font-size:21px; }
h3 { margin:26px 0 8px; font-size:17px; }
h4 { margin:22px 0 6px; font-size:15px; }
p { margin:8px 0; }
.muted { color:var(--muted); }
pre { margin:8px 0 14px; padding:12px 14px; overflow:auto; white-space:pre-wrap; word-break:break-word; background:var(--soft); border:1px solid var(--line); border-radius:6px; font:12px/1.55 ui-monospace,SFMono-Regular,Consolas,monospace; }
table { width:100%; border-collapse:collapse; margin:10px 0 18px; font-size:13px; }
th,td { padding:8px 9px; border:1px solid var(--line); text-align:left; vertical-align:top; }
th { background:var(--soft); font-weight:600; }
ul,ol { padding-left:24px; }
.article { padding-top:6px; border-top:1px solid var(--line); }
.finding { break-inside:avoid-page; }
.badge { display:inline-block; padding:1px 7px; border-radius:999px; background:var(--soft); border:1px solid var(--line); font-size:12px; }
footer { max-width:1000px; margin:0 auto; padding:0 34px 40px; color:var(--muted); font-size:12px; }
details { margin:8px 0; }
summary { cursor:pointer; color:var(--accent); }
@media print { main,header,footer { max-width:none; padding-left:0; padding-right:0; } h2 { break-after:avoid; } }
</style>
</head>
<body>
<header>
  <h1>{{title}}</h1>
  <p class="meta">任务 #{{task_id}} · {{task_name}} · 生成时间 {{generated_at}} · 模板 {{template_name}}</p>
</header>
<main>
<section><h2>概述</h2>{{overview}}</section>
<section><h2>测试范围</h2>{{scope}}</section>
<section><h2>漏洞汇总</h2>{{summary}}</section>
<section><h2>漏洞详情</h2>{{findings}}</section>
<section><h2>修复建议</h2>{{remediation}}</section>
<section><h2>附录</h2>{{appendix}}</section>
</main>
<footer>由 vermilion 报告中心生成。POC/CVSS 与复核结论来自正式漏洞记录；历史报告版本不会随模板修改而重写。</footer>
</body>
</html>
`

var (
	reportCenterTemplateRE = regexp.MustCompile(`\{\{([a-z0-9_]+)\}\}`)
	reportCenterUnsafeHTML = regexp.MustCompile(`(?is)<\s*(script|iframe|object|embed)\b|javascript\s*:|data\s*:\s*text/html|\son[a-z]+\s*=`)
	reportCenterKnownKeys  = map[string]bool{
		"title": true, "task_id": true, "task_name": true, "generated_at": true, "template_name": true,
		"overview": true, "scope": true, "summary": true, "findings": true, "remediation": true, "appendix": true,
	}
)

func (s *Server) ensureReportCenterBuiltins() error {
	builtins := []struct {
		key, name, kind, description, body string
	}{
		{reportCenterBuiltinMarkdownKey, "标准渗透测试报告（Markdown）", "markdown", "适合在线预览、复制和继续编辑的标准交付报告。", reportCenterStandardMarkdownTemplate},
		{reportCenterBuiltinHTMLKey, "正式交付报告（HTML）", "html", "适合直接发送或打印的独立 HTML 报告，禁止脚本和嵌入内容。", reportCenterStandardHTMLTemplate},
	}
	for _, item := range builtins {
		if _, err := s.m.pg.InsertReportCenterBuiltinIfAbsent(item.key, item.name, item.kind, item.description, item.body, reportCenterStandardSections); err != nil {
			return err
		}
	}
	return nil
}

func reportCenterParseID(raw string) int64 {
	id, _ := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	return id
}

func reportCenterNormalizeSections(raw []string) []string {
	out := make([]string, 0, len(raw))
	seen := map[string]bool{}
	for _, item := range raw {
		item = strings.TrimSpace(item)
		if item == "" || seen[item] {
			continue
		}
		seen[item] = true
		out = append(out, item)
	}
	return out
}

func validateReportCenterTemplate(kind, body string, required []string) ([]string, error) {
	if kind != "markdown" && kind != "html" {
		return nil, errors.New("kind 必须是 markdown 或 html")
	}
	if strings.TrimSpace(body) == "" {
		return nil, errors.New("模板正文不能为空")
	}
	required = reportCenterNormalizeSections(required)
	if len(required) == 0 {
		return nil, errors.New("至少填写一个必填章节")
	}
	for _, section := range required {
		if !strings.Contains(body, section) {
			return nil, fmt.Errorf("模板正文缺少必填章节：%s", section)
		}
	}
	placeholders := reportCenterTemplateRE.FindAllStringSubmatch(body, -1)
	for _, match := range placeholders {
		if len(match) > 1 && !reportCenterKnownKeys[match[1]] {
			return nil, fmt.Errorf("模板包含未知占位符：{{%s}}", match[1])
		}
	}
	if !strings.Contains(body, "{{title}}") {
		return nil, errors.New("模板必须包含 {{title}}")
	}
	hasContent := false
	for _, key := range []string{"overview", "scope", "summary", "findings", "remediation", "appendix"} {
		if strings.Contains(body, "{{"+key+"}}") {
			hasContent = true
			break
		}
	}
	if !hasContent {
		return nil, errors.New("模板必须至少包含一个内容占位符（overview/scope/summary/findings/remediation/appendix）")
	}
	if kind == "html" && reportCenterUnsafeHTML.MatchString(body) {
		return nil, errors.New("HTML 模板禁止 script、iframe、object、embed、javascript:、data:text/html 和内联事件处理器")
	}
	return required, nil
}

func validateReportCenterContent(kind, content string, required []string) error {
	if strings.TrimSpace(content) == "" {
		return errors.New("报告正文不能为空")
	}
	for _, section := range required {
		if !strings.Contains(content, section) {
			return fmt.Errorf("报告缺少必填章节：%s", section)
		}
	}
	if kind == "html" && reportCenterUnsafeHTML.MatchString(content) {
		return errors.New("HTML 报告禁止 script、iframe、object、embed、javascript:、data:text/html 和内联事件处理器")
	}
	return nil
}

func renderReportCenterTemplate(body string, values map[string]string) string {
	return reportCenterTemplateRE.ReplaceAllStringFunc(body, func(match string) string {
		sub := reportCenterTemplateRE.FindStringSubmatch(match)
		if len(sub) < 2 {
			return match
		}
		if value, ok := values[sub[1]]; ok {
			return value
		}
		return match
	})
}

func (s *Server) listReportCenterTemplates(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureReportCenterBuiltins(); err != nil {
		writeErr(w, http.StatusInternalServerError, "初始化报告模板失败: "+err.Error())
		return
	}
	items, err := s.m.pg.ListReportCenterTemplates()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) createReportCenterTemplate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name             string   `json:"name"`
		Kind             string   `json:"kind"`
		Description      string   `json:"description"`
		Body             string   `json:"body"`
		RequiredSections []string `json:"required_sections"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	body.Kind = strings.ToLower(strings.TrimSpace(body.Kind))
	if body.Name == "" {
		writeErr(w, http.StatusBadRequest, "模板名称不能为空")
		return
	}
	required, err := validateReportCenterTemplate(body.Kind, body.Body, body.RequiredSections)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	tpl, err := s.m.pg.CreateReportCenterTemplate(r.Context(), body.Name, body.Kind, strings.TrimSpace(body.Description), body.Body, required)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "保存模板失败（名称可能已存在）: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, tpl)
}

func (s *Server) updateReportCenterTemplate(w http.ResponseWriter, r *http.Request) {
	id := reportCenterParseID(r.PathValue("id"))
	if id <= 0 {
		writeErr(w, http.StatusBadRequest, "bad template id")
		return
	}
	existing, err := s.m.pg.GetReportCenterTemplate(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if existing == nil {
		writeErr(w, http.StatusNotFound, "template not found")
		return
	}
	var body struct {
		Name             string   `json:"name"`
		Kind             string   `json:"kind"`
		Description      string   `json:"description"`
		Body             string   `json:"body"`
		RequiredSections []string `json:"required_sections"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	name := strings.TrimSpace(body.Name)
	kind := strings.ToLower(strings.TrimSpace(body.Kind))
	if name == "" {
		name = existing.Name
	}
	if kind == "" {
		kind = existing.Kind
	}
	if existing.Builtin {
		// Built-ins are seeded by their stable key, so name/kind are immutable.
		name, kind = existing.Name, existing.Kind
	}
	required, err := validateReportCenterTemplate(kind, body.Body, body.RequiredSections)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	tpl, err := s.m.pg.UpdateReportCenterTemplate(r.Context(), id, name, kind, strings.TrimSpace(body.Description), body.Body, required)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "保存模板失败: "+err.Error())
		return
	}
	if tpl == nil {
		writeErr(w, http.StatusNotFound, "template not found")
		return
	}
	writeJSON(w, http.StatusOK, tpl)
}

func (s *Server) deleteReportCenterTemplate(w http.ResponseWriter, r *http.Request) {
	id := reportCenterParseID(r.PathValue("id"))
	if id <= 0 {
		writeErr(w, http.StatusBadRequest, "bad template id")
		return
	}
	existing, err := s.m.pg.GetReportCenterTemplate(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if existing == nil {
		writeErr(w, http.StatusNotFound, "template not found")
		return
	}
	if existing.Builtin {
		writeErr(w, http.StatusBadRequest, "内置模板不能删除，可以编辑其正文")
		return
	}
	n, err := s.m.pg.DeleteReportCenterTemplate(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if n == 0 {
		writeErr(w, http.StatusNotFound, "template not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) listReportCenterReports(w http.ResponseWriter, r *http.Request) {
	page := max(atoiDefault(r.URL.Query().Get("page"), 1), 1)
	pageSize := atoiDefault(r.URL.Query().Get("pageSize"), 20)
	if pageSize <= 0 {
		pageSize = 20
	}
	if pageSize > 100 {
		pageSize = 100
	}
	items, total, err := s.m.pg.ListReportCenterReports(page, pageSize)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total, "page": page, "page_size": pageSize})
}

func (s *Server) createReportCenterReport(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureReportCenterBuiltins(); err != nil {
		writeErr(w, http.StatusInternalServerError, "初始化报告模板失败: "+err.Error())
		return
	}
	var body struct {
		TaskID     string `json:"task_id"`
		TemplateID string `json:"template_id"`
		Title      string `json:"title"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	taskID := reportCenterParseID(body.TaskID)
	templateID := reportCenterParseID(body.TemplateID)
	if taskID <= 0 || templateID <= 0 {
		writeErr(w, http.StatusBadRequest, "task_id 和 template_id 必填")
		return
	}
	task, err := s.m.pg.GetTask(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if task == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	tpl, err := s.m.pg.GetReportCenterTemplate(templateID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if tpl == nil {
		writeErr(w, http.StatusNotFound, "template not found")
		return
	}
	findings, err := s.reportCenterTaskFindings(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	title := strings.TrimSpace(body.Title)
	if title == "" {
		title = reportCenterDefaultTitle(task)
	}
	content, err := s.buildReportCenterContent(task, tpl, findings, title)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := validateReportCenterContent(tpl.Kind, content, tpl.RequiredSections); err != nil {
		writeErr(w, http.StatusInternalServerError, "生成的报告未通过模板校验: "+err.Error())
		return
	}
	created, err := s.m.pg.CreateReportCenterReport(r.Context(), db.ReportCenterCreate{
		TaskID: &taskID, TaskName: reportCenterTaskDisplayName(task), Title: title, Kind: tpl.Kind,
		TemplateID: &templateID, TemplateName: tpl.Name, TemplateBody: tpl.Body,
		RequiredSections: tpl.RequiredSections, Content: content, Editor: reportCenterOperator,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, created)
}

func (s *Server) getReportCenterReport(w http.ResponseWriter, r *http.Request) {
	id := reportCenterParseID(r.PathValue("id"))
	if id <= 0 {
		writeErr(w, http.StatusBadRequest, "bad report id")
		return
	}
	report, err := s.m.pg.GetReportCenterReport(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if report == nil {
		writeErr(w, http.StatusNotFound, "report not found")
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) updateReportCenterReport(w http.ResponseWriter, r *http.Request) {
	id := reportCenterParseID(r.PathValue("id"))
	if id <= 0 {
		writeErr(w, http.StatusBadRequest, "bad report id")
		return
	}
	current, err := s.m.pg.GetReportCenterReport(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if current == nil {
		writeErr(w, http.StatusNotFound, "report not found")
		return
	}
	var body struct {
		Title   string `json:"title"`
		Content string `json:"content"`
		Note    string `json:"note"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	title := strings.TrimSpace(body.Title)
	if title == "" {
		title = current.Title
	}
	content := body.Content
	if strings.TrimSpace(content) == "" {
		content = current.Content
	}
	if err := validateReportCenterContent(current.Kind, content, current.TemplateRequiredSections); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	note := strings.TrimSpace(body.Note)
	if note == "" {
		note = "在线编辑保存"
	}
	updated, err := s.m.pg.UpdateReportCenterReport(r.Context(), id, title, content, reportCenterOperator, note)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if updated == nil {
		writeErr(w, http.StatusNotFound, "report not found")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) restoreReportCenterVersion(w http.ResponseWriter, r *http.Request) {
	id := reportCenterParseID(r.PathValue("id"))
	if id <= 0 {
		writeErr(w, http.StatusBadRequest, "bad report id")
		return
	}
	var body struct {
		Version int    `json:"version"`
		Note    string `json:"note"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	if body.Version <= 0 {
		writeErr(w, http.StatusBadRequest, "version 必须大于 0")
		return
	}
	restored, err := s.m.pg.RestoreReportCenterVersion(r.Context(), id, body.Version, reportCenterOperator, body.Note)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if restored == nil {
		writeErr(w, http.StatusNotFound, "report or version not found")
		return
	}
	writeJSON(w, http.StatusOK, restored)
}

func (s *Server) deleteReportCenterReport(w http.ResponseWriter, r *http.Request) {
	id := reportCenterParseID(r.PathValue("id"))
	if id <= 0 {
		writeErr(w, http.StatusBadRequest, "bad report id")
		return
	}
	n, err := s.m.pg.DeleteReportCenterReport(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if n == 0 {
		writeErr(w, http.StatusNotFound, "report not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": id})
}

func reportCenterTaskDisplayName(task *db.Task) string {
	if task == nil {
		return ""
	}
	if strings.TrimSpace(task.Name) != "" {
		return task.Name
	}
	if strings.TrimSpace(task.Description) != "" {
		return findingReviewTruncate(strings.TrimSpace(task.Description), 60)
	}
	return fmt.Sprintf("任务 #%d", task.ID)
}

func reportCenterDefaultTitle(task *db.Task) string {
	name := reportCenterTaskDisplayName(task)
	if name == "" {
		return "安全测试报告"
	}
	return name + " · 安全测试报告"
}

// reportCenterTaskFindings returns the findings that belong in a deliverable
// report: live (not in recycle bin), not explicitly suppressed as honeypot, and
// not already triaged as false positive / ignored / duplicate.
func (s *Server) reportCenterTaskFindings(taskID int64) ([]*db.DBFinding, error) {
	fs, err := s.m.pg.ListFindingsForExport(db.FindingFilter{TaskID: strconv.FormatInt(taskID, 10)}, nil)
	if err != nil {
		return nil, err
	}
	out := make([]*db.DBFinding, 0, len(fs))
	for _, f := range fs {
		if f == nil {
			continue
		}
		switch f.Status {
		case db.FindingFalsePositive, db.FindingIgnored, db.FindingDuplicate:
			continue
		}
		if f.TaskID != nil && f.NodeID != nil {
			suppressed, err := s.m.pg.FindingTargetHoneypotSuppressed(f.ID)
			if err != nil {
				return nil, err
			}
			if suppressed {
				continue
			}
		}
		out = append(out, f)
	}
	return out, nil
}

func reportCenterSeverityLabel(s string) string {
	switch s {
	case db.SeverityCritical:
		return "严重"
	case db.SeverityHigh:
		return "高危"
	case db.SeverityMedium:
		return "中危"
	case db.SeverityLow:
		return "低危"
	default:
		return s
	}
}

func reportCenterStatusLabel(s string) string {
	switch s {
	case db.FindingPending:
		return "待处理"
	case db.FindingInProgress:
		return "处理中"
	case db.FindingConfirmed:
		return "已确认"
	case db.FindingResolved:
		return "已处理"
	case db.FindingFixed:
		return "已修复"
	case db.FindingFalsePositive:
		return "误报"
	case db.FindingIgnored:
		return "忽略"
	case db.FindingDuplicate:
		return "重复"
	case db.FindingRiskAccepted:
		return "风险接受"
	default:
		return s
	}
}

func reportCenterReviewLabel(s string) string {
	switch s {
	case db.FindingReviewAIConfirmed:
		return "AI 已确认"
	case db.FindingReviewAINeedsMoreEvidence:
		return "AI 需补充证据"
	case db.FindingReviewAINotReproducible:
		return "AI 未能复现"
	case db.FindingReviewOperatorConfirmed:
		return "人工已确认"
	case db.FindingReviewOperatorDisputed:
		return "人工有异议"
	case db.FindingReviewOperatorNeedsMore:
		return "人工需补充证据"
	default:
		return "未复核"
	}
}

func reportCenterCVSSLabel(f *db.DBFinding) string {
	if f.CVSSVector == "" && f.CVSSScore == 0 {
		return "未评分"
	}
	return fmt.Sprintf("%.1f（%s）", f.CVSSScore, f.CVSSVector)
}

func reportCenterMarkdownCell(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "|", `\|`)
	s = strings.ReplaceAll(s, "\r\n", "<br>")
	s = strings.ReplaceAll(s, "\n", "<br>")
	return s
}

func reportCenterCodeBlock(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "（空）"
	}
	fence := "```"
	for strings.Contains(s, fence) {
		fence += "`"
	}
	return fence + "\n" + s + "\n" + fence
}

// reportCenterExtractRecommendation pulls a remediation section out of the
// reporter-generated detailed Markdown report when one exists. It is best-effort
// and never invents content.
func reportCenterExtractRecommendation(markdown string) string {
	lines := strings.Split(markdown, "\n")
	level := 0
	collecting := false
	var out []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			headingLevel := 0
			for headingLevel < len(trimmed) && trimmed[headingLevel] == '#' {
				headingLevel++
			}
			title := strings.TrimSpace(strings.TrimLeft(trimmed, "#"))
			lower := strings.ToLower(title)
			if collecting && headingLevel <= level {
				break
			}
			if !collecting && (strings.Contains(title, "修复建议") || strings.Contains(title, "修复方案") || strings.Contains(title, "加固建议") || strings.Contains(lower, "remediation") || strings.Contains(lower, "recommendation")) {
				collecting = true
				level = headingLevel
				continue
			}
		}
		if collecting {
			out = append(out, line)
		}
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
}

func reportCenterAssets(findings []*db.DBFinding, assets map[int64]*db.Asset) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, f := range findings {
		for _, id := range f.AssetIDs {
			a := assets[id]
			if a == nil {
				continue
			}
			label := assetLabel(a)
			if label != "" && !seen[label] {
				seen[label] = true
				out = append(out, label)
			}
		}
	}
	return out
}

// buildReportCenterContent produces Markdown or HTML fragments appropriate for
// the template kind. Values injected into HTML are escaped or prebuilt HTML
// fragments; Markdown values are raw Markdown.
func (s *Server) buildReportCenterContent(task *db.Task, tpl *db.ReportCenterTemplate, findings []*db.DBFinding, title string) (string, error) {
	if task == nil || tpl == nil {
		return "", errors.New("task and template required")
	}
	assets := s.resolveFindingAssets(findings)
	assetList := reportCenterAssets(findings, assets)
	generatedAt := time.Now().Format("2006-01-02 15:04:05")
	counts := map[string]int{}
	var complete, reviewed, operatorReviewed int
	for _, f := range findings {
		counts[f.Severity]++
		if f.POCComplete() {
			complete++
		}
		if f.ReviewStatus != "" && f.ReviewStatus != db.FindingReviewUnreviewed {
			reviewed++
		}
		if f.ReviewStatus == db.FindingReviewOperatorConfirmed || f.ReviewStatus == db.FindingReviewOperatorDisputed || f.ReviewStatus == db.FindingReviewOperatorNeedsMore {
			operatorReviewed++
		}
	}
	overviewPlain := fmt.Sprintf("本报告由 vermilion 任务 #%d 的正式漏洞记录生成，共纳入 %d 条漏洞（严重 %d、高危 %d、中危 %d、低危 %d）。其中 %d 条具备完整的结构化复现 POC，%d 条已有模型或人工复核记录，%d 条已经过人工复核。误报、忽略、重复和蜜罐已抑制的发现不纳入本报告。",
		task.ID, len(findings), counts[db.SeverityCritical], counts[db.SeverityHigh], counts[db.SeverityMedium], counts[db.SeverityLow], complete, reviewed, operatorReviewed)
	overviewMD := strings.Replace(overviewPlain, fmt.Sprintf("共纳入 %d 条漏洞", len(findings)), fmt.Sprintf("共纳入 **%d** 条漏洞", len(findings)), 1)

	scopeMD := fmt.Sprintf("- 任务：#%d %s\n- 任务目标：%s\n- 纳入漏洞：%d 条\n- 涉及资产：%s\n", task.ID, reportCenterTaskDisplayName(task), strings.TrimSpace(task.Goal), len(findings), reportCenterInlineList(assetList, "未关联可展示的资产"))

	var summaryMD strings.Builder
	if len(findings) == 0 {
		summaryMD.WriteString("本次任务没有可纳入报告的正式漏洞发现。\n")
	} else {
		summaryMD.WriteString("| # | 漏洞 | 严重等级 | CVSS | 状态 | POC | 复核 |\n|---|---|---|---|---|---|---|\n")
		for i, f := range findings {
			pocLabel := "缺失"
			if f.POCComplete() {
				pocLabel = "完整"
			}
			fmt.Fprintf(&summaryMD, "| %d | %s | %s | %s | %s | %s | %s |\n", i+1,
				reportCenterMarkdownCell(reportCenterFindingTitle(f)), reportCenterSeverityLabel(f.Severity),
				reportCenterMarkdownCell(reportCenterCVSSLabel(f)), reportCenterStatusLabel(f.Status), pocLabel,
				reportCenterReviewLabel(f.ReviewStatus))
		}
	}

	var findingsMD strings.Builder
	var findingsHTML strings.Builder
	var remediationMD strings.Builder
	var remediationHTML strings.Builder
	if len(findings) == 0 {
		findingsMD.WriteString("没有需要展开的漏洞记录。\n")
		findingsHTML.WriteString("<p class=\"muted\">没有需要展开的漏洞记录。</p>")
		remediationMD.WriteString("没有需要修复的漏洞。\n")
		remediationHTML.WriteString("<p class=\"muted\">没有需要修复的漏洞。</p>")
	} else {
		for i, f := range findings {
			poc := db.NormalizeFindingPOC(&db.FindingPOC{Filename: f.POCFilename, Script: f.POCScript, Command: f.POCCommand, SuccessCriteria: f.POCSuccessCriteria, ActualOutput: f.POCActualOutput})
			title := reportCenterFindingTitle(f)
			fmt.Fprintf(&findingsMD, "### %d. %s（#%d）\n\n", i+1, title, f.ID)
			fmt.Fprintf(&findingsMD, "- 严重等级：%s\n- 提交 CVSS：%s\n- 处理状态：%s\n- 复核状态：%s\n- 原始提交等级：%s\n- 摘要：%s\n\n",
				reportCenterSeverityLabel(f.Severity), reportCenterCVSSLabel(f), reportCenterStatusLabel(f.Status), reportCenterReviewLabel(f.ReviewStatus), reportCenterSeverityLabel(f.OriginalSeverity), reportCenterMarkdownCell(f.Summary))
			if f.POCComplete() {
				if poc.Filename != "" {
					fmt.Fprintf(&findingsMD, "- POC 文件：`%s`\n", poc.Filename)
				}
				fmt.Fprintf(&findingsMD, "- 复现命令：\n\n%s\n\n- 成功判定：%s\n\n", reportCenterCodeBlock(poc.Command), poc.SuccessCriteria)
				fmt.Fprintf(&findingsMD, "- 复现脚本 / 步骤：\n\n%s\n\n- 实际输出：\n\n%s\n\n", reportCenterCodeBlock(poc.Script), reportCenterCodeBlock(poc.ActualOutput))
			} else {
				findingsMD.WriteString("- 结构化 POC：未提交完整 POC（script / command / success_criteria / actual_output 缺失）。\n\n")
			}
			if f.Evidence != "" {
				fmt.Fprintf(&findingsMD, "- 文字证据：\n\n%s\n\n", reportCenterCodeBlock(f.Evidence))
			}
			if f.Report != "" {
				fmt.Fprintf(&findingsMD, "#### 详细报告（Markdown）\n\n%s\n\n", f.Report)
			}

			fmt.Fprintf(&findingsHTML, "<article class=\"finding article\"><h3>%d. %s <span class=\"muted\">#%d</span></h3>", i+1, html.EscapeString(title), f.ID)
			fmt.Fprintf(&findingsHTML, "<p><span class=\"badge\">%s</span> · CVSS %s · 状态 %s · 复核 %s</p>", html.EscapeString(reportCenterSeverityLabel(f.Severity)), html.EscapeString(reportCenterCVSSLabel(f)), html.EscapeString(reportCenterStatusLabel(f.Status)), html.EscapeString(reportCenterReviewLabel(f.ReviewStatus)))
			if strings.TrimSpace(f.Summary) != "" {
				fmt.Fprintf(&findingsHTML, "<p><strong>摘要：</strong>%s</p>", html.EscapeString(f.Summary))
			}
			if f.POCComplete() {
				if poc.Filename != "" {
					fmt.Fprintf(&findingsHTML, "<p><strong>POC 文件：</strong><code>%s</code></p>", html.EscapeString(poc.Filename))
				}
				fmt.Fprintf(&findingsHTML, "<p><strong>复现命令：</strong></p><pre>%s</pre>", html.EscapeString(poc.Command))
				fmt.Fprintf(&findingsHTML, "<p><strong>成功判定：</strong>%s</p>", html.EscapeString(poc.SuccessCriteria))
				fmt.Fprintf(&findingsHTML, "<p><strong>复现脚本 / 步骤：</strong></p><pre>%s</pre>", html.EscapeString(poc.Script))
				fmt.Fprintf(&findingsHTML, "<p><strong>实际输出：</strong></p><pre>%s</pre>", html.EscapeString(poc.ActualOutput))
			} else {
				findingsHTML.WriteString("<p class=\"muted\">未提交完整的结构化 POC。</p>")
			}
			if f.Evidence != "" {
				fmt.Fprintf(&findingsHTML, "<p><strong>文字证据：</strong></p><pre>%s</pre>", html.EscapeString(f.Evidence))
			}
			if f.Report != "" {
				fmt.Fprintf(&findingsHTML, "<details><summary>详细报告（Markdown）</summary><pre>%s</pre></details>", html.EscapeString(f.Report))
			}
			findingsHTML.WriteString("</article>")

			recommendation := reportCenterExtractRecommendation(f.Report)
			if strings.TrimSpace(recommendation) == "" {
				recommendation = "结合本漏洞的复现 POC 与实际证据完成修复；修复后重新执行同一 POC 验证不再成功，并在目标环境完成回归测试。"
			}
			fmt.Fprintf(&remediationMD, "### #%d %s\n\n%s\n\n", f.ID, title, recommendation)
			fmt.Fprintf(&remediationHTML, "<h3>#%d %s</h3><div class=\"remediation\">%s</div>", f.ID, html.EscapeString(title), reportCenterTextToHTML(recommendation))
		}
	}

	appendixMD := fmt.Sprintf("- 报告模板：%s\n- 生成时间：%s\n- 纳入的漏洞编号：%s\n- 证据口径：以正式 finding 的 POC、文字证据、流量绑定与复核事件为准；AI 复核只提供建议，人工复核结论单独记录。\n",
		tpl.Name, generatedAt, reportCenterFindingIDs(findings))
	appendixHTML := fmt.Sprintf("<ul><li>报告模板：%s</li><li>生成时间：%s</li><li>纳入的漏洞编号：%s</li><li>证据口径：以正式 finding 的 POC、文字证据、流量绑定与复核事件为准；AI 复核只提供建议，人工复核结论单独记录。</li></ul>",
		html.EscapeString(tpl.Name), html.EscapeString(generatedAt), html.EscapeString(reportCenterFindingIDs(findings)))

	values := map[string]string{
		"title":         reportCenterScalar(tpl.Kind, title),
		"task_id":       reportCenterScalar(tpl.Kind, strconv.FormatInt(task.ID, 10)),
		"task_name":     reportCenterScalar(tpl.Kind, reportCenterTaskDisplayName(task)),
		"generated_at":  reportCenterScalar(tpl.Kind, generatedAt),
		"template_name": reportCenterScalar(tpl.Kind, tpl.Name),
	}
	if tpl.Kind == "html" {
		values["overview"] = "<p>" + html.EscapeString(overviewPlain) + "</p>"
		values["scope"] = "<ul>" + reportCenterListHTML(assetList, "未关联可展示的资产") + "</ul><p>" + html.EscapeString("任务目标："+strings.TrimSpace(task.Goal)) + "</p>"
		values["summary"] = reportCenterSummaryHTML(findings)
		values["findings"] = findingsHTML.String()
		values["remediation"] = remediationHTML.String()
		values["appendix"] = appendixHTML
	} else {
		values["overview"] = overviewMD
		values["scope"] = scopeMD
		values["summary"] = summaryMD.String()
		values["findings"] = findingsMD.String()
		values["remediation"] = remediationMD.String()
		values["appendix"] = appendixMD
	}
	content := renderReportCenterTemplate(tpl.Body, values)
	if err := validateReportCenterContent(tpl.Kind, content, tpl.RequiredSections); err != nil {
		return "", err
	}
	return content, nil
}

func reportCenterScalar(kind, value string) string {
	if kind == "html" {
		return html.EscapeString(value)
	}
	return value
}

func reportCenterInlineList(values []string, empty string) string {
	if len(values) == 0 {
		return empty
	}
	return strings.Join(values, "、")
}

func reportCenterListHTML(values []string, empty string) string {
	if len(values) == 0 {
		return "<li>" + html.EscapeString(empty) + "</li>"
	}
	var b strings.Builder
	for _, item := range values {
		b.WriteString("<li>")
		b.WriteString(html.EscapeString(item))
		b.WriteString("</li>")
	}
	return b.String()
}

func reportCenterSummaryHTML(findings []*db.DBFinding) string {
	if len(findings) == 0 {
		return "<p class=\"muted\">本次任务没有可纳入报告的正式漏洞发现。</p>"
	}
	var b strings.Builder
	b.WriteString("<table><thead><tr><th>#</th><th>漏洞</th><th>严重等级</th><th>CVSS</th><th>状态</th><th>POC</th><th>复核</th></tr></thead><tbody>")
	for i, f := range findings {
		pocLabel := "缺失"
		if f.POCComplete() {
			pocLabel = "完整"
		}
		fmt.Fprintf(&b, "<tr><td>%d</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>", i+1,
			html.EscapeString(reportCenterFindingTitle(f)), html.EscapeString(reportCenterSeverityLabel(f.Severity)),
			html.EscapeString(reportCenterCVSSLabel(f)), html.EscapeString(reportCenterStatusLabel(f.Status)),
			html.EscapeString(pocLabel), html.EscapeString(reportCenterReviewLabel(f.ReviewStatus)))
	}
	b.WriteString("</tbody></table>")
	return b.String()
}

func reportCenterTextToHTML(text string) string {
	text = strings.TrimSpace(text)
	if text == "" {
		return ""
	}
	lines := strings.Split(text, "\n")
	var b strings.Builder
	for _, line := range lines {
		b.WriteString(html.EscapeString(line))
		b.WriteString("<br>")
	}
	return b.String()
}

func reportCenterFindingIDs(findings []*db.DBFinding) string {
	if len(findings) == 0 {
		return "（无）"
	}
	ids := make([]string, 0, len(findings))
	for _, f := range findings {
		ids = append(ids, "#"+strconv.FormatInt(f.ID, 10))
	}
	return strings.Join(ids, "、")
}

func reportCenterFindingTitle(f *db.DBFinding) string {
	if f == nil {
		return ""
	}
	if strings.TrimSpace(f.Name) != "" {
		return strings.TrimSpace(f.Name)
	}
	if strings.TrimSpace(f.VulnClass) != "" {
		return strings.TrimSpace(f.VulnClass)
	}
	return "未命名漏洞"
}

// reportCenterBundleFinding is the evidence.json entry in a downloaded ZIP.
type reportCenterBundleFinding struct {
	ID             string          `json:"id"`
	Name           string          `json:"name"`
	VulnClass      string          `json:"vulnclass"`
	Severity       string          `json:"severity"`
	Status         string          `json:"status"`
	Summary        string          `json:"summary"`
	Evidence       string          `json:"evidence"`
	CVSS           *db.FindingCVSS `json:"cvss,omitempty"`
	POC            *db.FindingPOC  `json:"poc,omitempty"`
	ReviewStatus   string          `json:"review_status"`
	DetailedReport string          `json:"detailed_report,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
}

func (s *Server) reportCenterEvidenceBundle(report *db.ReportCenterReport) ([]byte, error) {
	out := []reportCenterBundleFinding{}
	if strings.TrimSpace(report.TaskID) != "" {
		taskID := reportCenterParseID(report.TaskID)
		if taskID > 0 {
			fs, err := s.reportCenterTaskFindings(taskID)
			if err != nil {
				return nil, err
			}
			for _, f := range fs {
				item := reportCenterBundleFinding{
					ID: strconv.FormatInt(f.ID, 10), Name: reportCenterFindingTitle(f), VulnClass: f.VulnClass,
					Severity: f.Severity, Status: f.Status, Summary: f.Summary, Evidence: f.Evidence,
					ReviewStatus: f.ReviewStatus, DetailedReport: f.Report, CreatedAt: f.CreatedAt,
				}
				if f.POCFilename != "" || f.POCScript != "" || f.POCCommand != "" || f.POCSuccessCriteria != "" || f.POCActualOutput != "" {
					item.POC = &db.FindingPOC{Filename: f.POCFilename, Script: f.POCScript, Command: f.POCCommand, SuccessCriteria: f.POCSuccessCriteria, ActualOutput: f.POCActualOutput}
				}
				if f.CVSSVector != "" || f.CVSSScore != 0 {
					item.CVSS = &db.FindingCVSS{Score: f.CVSSScore, Vector: f.CVSSVector}
				}
				out = append(out, item)
			}
		}
	}
	return json.MarshalIndent(out, "", "  ")
}

func (s *Server) downloadReportCenterReport(w http.ResponseWriter, r *http.Request) {
	id := reportCenterParseID(r.PathValue("id"))
	if id <= 0 {
		writeErr(w, http.StatusBadRequest, "bad report id")
		return
	}
	report, err := s.m.pg.GetReportCenterReport(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if report == nil {
		writeErr(w, http.StatusNotFound, "report not found")
		return
	}
	if strings.EqualFold(r.URL.Query().Get("format"), "zip") {
		buf, err := s.reportCenterZip(report)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="report-%d-v%d.zip"`, report.ID, report.Version))
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(buf)
		return
	}
	ext, contentType := "md", "text/markdown; charset=utf-8"
	if report.Kind == "html" {
		ext, contentType = "html", "text/html; charset=utf-8"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="report-%d-v%d.%s"`, report.ID, report.Version, ext))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write([]byte(report.Content))
}

func (s *Server) reportCenterZip(report *db.ReportCenterReport) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	now := time.Now()
	add := func(name, content string) error {
		header := &zip.FileHeader{Name: name, Method: zip.Deflate}
		header.Modified = now
		w, err := zw.CreateHeader(header)
		if err != nil {
			return err
		}
		_, err = w.Write([]byte(content))
		return err
	}
	ext := "md"
	if report.Kind == "html" {
		ext = "html"
	}
	meta, err := json.MarshalIndent(map[string]any{
		"report_id": report.ID, "title": report.Title, "kind": report.Kind, "version": report.Version,
		"task_id": report.TaskID, "task_name": report.TaskName, "template_name": report.TemplateName,
		"created_at": report.CreatedAt, "updated_at": report.UpdatedAt,
		"required_sections": report.TemplateRequiredSections,
	}, "", "  ")
	if err != nil {
		return nil, err
	}
	evidence, err := s.reportCenterEvidenceBundle(report)
	if err != nil {
		return nil, err
	}
	if err := add("report-"+strconv.FormatInt(report.ID, 10)+".v"+strconv.Itoa(report.Version)+"."+ext, report.Content); err != nil {
		return nil, err
	}
	if err := add("meta.json", string(meta)); err != nil {
		return nil, err
	}
	if err := add("evidence.json", string(evidence)); err != nil {
		return nil, err
	}
	if err := add("README.txt", "报告包内容：报告源文件、meta.json（报告与模板元数据）、evidence.json（纳入报告的结构化 finding 证据与 POC）。\n"); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
