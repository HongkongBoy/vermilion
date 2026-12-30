package server

import (
	"strings"
	"testing"

	"norma/llm"
	"vermilion/db"
)

func TestReportCenterTemplateValidation(t *testing.T) {
	validMD := "# {{title}}\n\n## 概述\n\n{{overview}}\n\n## 测试范围\n\n{{scope}}\n\n## 漏洞详情\n\n{{findings}}\n\n## 修复建议\n\n{{remediation}}"
	if _, err := validateReportCenterTemplate("markdown", validMD, []string{"概述", "测试范围", "漏洞详情", "修复建议"}); err != nil {
		t.Fatalf("valid markdown template rejected: %v", err)
	}
	if _, err := validateReportCenterTemplate("markdown", strings.Replace(validMD, "## 修复建议", "", 1), []string{"概述", "测试范围", "漏洞详情", "修复建议"}); err == nil {
		t.Fatal("template missing a required section accepted")
	}
	if _, err := validateReportCenterTemplate("markdown", validMD+"\n{{unknown_placeholder}}", []string{"概述"}); err == nil {
		t.Fatal("unknown placeholder accepted")
	}
	if _, err := validateReportCenterTemplate("markdown", "## 概述\n\n{{overview}}", []string{"概述"}); err == nil {
		t.Fatal("template without {{title}} accepted")
	}
	validHTML := `<!doctype html><html><head><title>{{title}}</title></head><body><h2>概述</h2>{{overview}}<h2>测试范围</h2>{{scope}}<h2>漏洞详情</h2>{{findings}}<h2>修复建议</h2>{{remediation}}</body></html>`
	if _, err := validateReportCenterTemplate("html", validHTML, []string{"概述", "测试范围", "漏洞详情", "修复建议"}); err != nil {
		t.Fatalf("valid html template rejected: %v", err)
	}
	if _, err := validateReportCenterTemplate("html", validHTML+"<script>alert(1)</script>", []string{"概述"}); err == nil {
		t.Fatal("script-bearing HTML template accepted")
	}
	if _, err := validateReportCenterTemplate("pdf", validMD, []string{"概述"}); err == nil {
		t.Fatal("unsupported template kind accepted")
	}
}

func TestRenderReportCenterTemplateAndContentValidation(t *testing.T) {
	body := "# {{title}}\n\n{{findings}}\n\n{{unknown}}"
	out := renderReportCenterTemplate(body, map[string]string{"title": "报告标题", "findings": "正文"})
	if !strings.Contains(out, "# 报告标题") || !strings.Contains(out, "正文") {
		t.Fatalf("rendered output missing replacements: %s", out)
	}
	if !strings.Contains(out, "{{unknown}}") {
		t.Fatal("unknown placeholder should remain visible")
	}
	if err := validateReportCenterContent("markdown", "# 标题\n\n## 概述\n\n{{findings}}", []string{"概述"}); err != nil {
		t.Fatalf("valid content rejected: %v", err)
	}
	if err := validateReportCenterContent("markdown", "# 标题", []string{"概述"}); err == nil {
		t.Fatal("content missing required section accepted")
	}
	if err := validateReportCenterContent("html", "<p>概述</p><script>x</script>", []string{"概述"}); err == nil {
		t.Fatal("content with script accepted")
	}
}

func TestReportCenterExtractRecommendation(t *testing.T) {
	report := "# 详细报告\n\n## 概述\n\n摘要\n\n## 修复建议\n\n升级到 1.2.3。\n\n限制访问。\n\n## 附录\n\n其它内容"
	got := reportCenterExtractRecommendation(report)
	if !strings.Contains(got, "升级到 1.2.3") || !strings.Contains(got, "限制访问") {
		t.Fatalf("recommendation not extracted: %q", got)
	}
	if strings.Contains(got, "其它内容") {
		t.Fatalf("recommendation extraction leaked following section: %q", got)
	}
	if got := reportCenterExtractRecommendation("# 报告\n\n没有修复章节"); got != "" {
		t.Fatalf("unexpected recommendation for report without section: %q", got)
	}
}

func TestDecodeFindingReviewJSON(t *testing.T) {
	var out findingAIReviewOutput
	raw := "```json\n{\"verdict\":\"confirmed\",\"severity\":\"high\",\"cvss\":{\"score\":8.1,\"vector\":\"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N\"},\"comment\":\"输出与成功判定一致\"}\n```"
	if err := decodeFindingReviewJSON(raw, &out); err != nil {
		t.Fatalf("decode fenced JSON: %v", err)
	}
	if out.Verdict != "confirmed" || out.Severity != "high" || out.CVSS.Score != 8.1 {
		t.Fatalf("decoded review=%+v", out)
	}
	if err := decodeFindingReviewJSON("not json", &out); err == nil {
		t.Fatal("non-JSON review accepted")
	}
}

func TestFindingReviewUserPromptContainsEvidence(t *testing.T) {
	f := &db.DBFinding{
		ID: 42, TaskName: "测试任务", Name: "命令执行", VulnClass: "rce", Severity: "high",
		OriginalSeverity: "medium", CVSSScore: 8.1, CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N",
		OriginalCVSSScore: 7.0, OriginalCVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		Summary: "执行 id 返回 uid=0", Evidence: "root output", POCFilename: "repro.sh",
		POCScript: "id", POCCommand: "bash repro.sh", POCSuccessCriteria: "输出 uid=0",
		POCActualOutput: "uid=0(root) gid=0(root)", Report: "现有详细报告",
	}
	prompt := findingReviewUserPrompt(f, nil)
	for _, want := range []string{"#42", "repro.sh", "bash repro.sh", "uid=0(root)", "CVSS:3.1/", "现有详细报告"} {
		if !strings.Contains(prompt, want) {
			t.Errorf("review prompt missing %q", want)
		}
	}
}

func TestFindingReviewResponseTextFallback(t *testing.T) {
	final := llm.Message{Content: []llm.ContentBlock{{Type: llm.BlockText, Text: `{"verdict":"confirmed"}`}}}
	if got := findingReviewResponseText(final); !strings.Contains(got, "confirmed") {
		t.Fatalf("final text not returned: %q", got)
	}
	thinkingOnly := llm.Message{Content: []llm.ContentBlock{{Type: llm.BlockThinking, Thinking: `{"verdict":"needs_more_evidence"}`}}}
	if got := findingReviewResponseText(thinkingOnly); !strings.Contains(got, "needs_more_evidence") {
		t.Fatalf("thinking fallback not returned: %q", got)
	}
	if got := findingReviewResponseText(llm.Message{}); got != "" {
		t.Fatalf("empty response = %q", got)
	}
}
