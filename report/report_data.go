// report_data.go：报告的结构化数据视图，供 Markdown 与 Word(docx) 生成共用。
// Build 把 Input 解析成 ReportData（含编号 + 等级/分类统计），Markdown 渲染与 python-docx
// 生成都基于同一份数据，保证界面报告与下载的 Word 一致。
package report

import (
	"encoding/json"
	"sort"
	"strings"
)

// ReportFinding 是单条漏洞的模板字段视图。
type ReportFinding struct {
	ID            string `json:"id"`             // critical-001 / high-010 ... 全局流水号
	Name          string `json:"name"`           // 漏洞名称
	VulnClass     string `json:"vulnclass"`      // 漏洞类别
	Severity      string `json:"severity"`       // 原始严重度（critical/high/...）
	SeverityLabel string `json:"severity_label"` // 严重/高危/中危/低危
	Summary       string `json:"summary"`        // 漏洞描述
	PoC           string `json:"poc"`            // 位置/问题代码/修复建议/PoC（evidence 原文）
}

// ReportData 是完整报告的结构化视图。
type ReportData struct {
	Title       string            `json:"title"`
	Goal        string            `json:"goal"`
	GeneratedAt string            `json:"generated_at"`
	ReportTitle string            `json:"report_title"`
	AssetMode   string            `json:"asset_mode"`
	SevCount    map[string]int    `json:"sev_count"`
	ClassCount  map[string]int    `json:"class_count"`
	Findings    []ReportFinding   `json:"findings"`
	Groups      []ReportSevGroup  `json:"groups"`
}

// ReportSevGroup 是按等级分组的结果（固定顺序：critical/high/medium/low/info）。
type ReportSevGroup struct {
	Severity     string          `json:"severity"`
	SeverityLabel string         `json:"severity_label"`
	Items        []ReportFinding `json:"items"`
}

// Build 把 Input 解析成 ReportData（编号全局流水、等级分组有序）。
func Build(in Input) ReportData {
	fs := make([]findingView, 0, len(in.Findings))
	for _, n := range in.Findings {
		fs = append(fs, parseFinding(n, in.HoneypotWarningSignals))
	}
	sort.SliceStable(fs, func(i, j int) bool { return severityRank(fs[i].Severity) < severityRank(fs[j].Severity) })

	reportTitle := sceneTitles[in.AssetMode]
	if reportTitle == "" {
		reportTitle = "渗透测试报告"
	}

	sevCount, classCount := summarize(fs)

	out := ReportData{
		Title:       in.Title,
		Goal:        in.Goal,
		GeneratedAt: in.GeneratedAt.Format("2006-01-02 15:04:05"),
		ReportTitle: reportTitle,
		AssetMode:   in.AssetMode,
		SevCount:    sevCount,
		ClassCount:  classCount,
		Findings:    make([]ReportFinding, 0, len(fs)),
		Groups:      []ReportSevGroup{},
	}

	idx := 0
	for _, s := range sevOrder {
		var group []ReportFinding
		for _, f := range fs {
			cur := strings.ToLower(f.Severity)
			match := cur == s
			if s == "" {
				match = strings.TrimSpace(f.Severity) == ""
			}
			if match {
				idx++
				prefix := strings.ToLower(nz(f.Severity, "info"))
				group = append(group, ReportFinding{
					ID:            fmtID(prefix, idx),
					Name:          f.Name,
					VulnClass:     f.VulnClass,
					Severity:      f.Severity,
					SeverityLabel: sevLabel[cur],
					Summary:       f.Summary,
					PoC:           f.PoC,
				})
			}
		}
		if len(group) > 0 {
			out.Findings = append(out.Findings, group...)
			out.Groups = append(out.Groups, ReportSevGroup{
				Severity:      s,
				SeverityLabel: sevLabel[s],
				Items:         group,
			})
		}
	}
	return out
}

// fmtID 生成编号（critical-001 风格，三位流水号）。
func fmtID(prefix string, idx int) string {
	return strings.ToLower(prefix) + "-" + fmt03(idx)
}

func fmt03(i int) string {
	if i < 10 {
		return "00" + itoa(i)
	}
	if i < 100 {
		return "0" + itoa(i)
	}
	return itoa(i)
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b [8]byte
	pos := len(b)
	for i > 0 {
		pos--
		b[pos] = byte('0' + i%10)
		i /= 10
	}
	return string(b[pos:])
}

// MarshalJSON 返回 ReportData 的 JSON（供 python-docx 脚本读取）。
func (d ReportData) MarshalJSONBytes() ([]byte, error) {
	return json.Marshal(d)
}