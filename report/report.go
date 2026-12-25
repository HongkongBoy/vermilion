// report.go：渲染可交付的报告 Markdown（任务目标、摘要、确认发现与证据）。
// 代码审计 / 软件安全审计（白盒）按正式代码审计报告模板结构输出（背景/概述/统计/逐条编号/结论），
// 渗透 / 漏洞挖掘等（黑盒）保持精简的发现列表。
// 主要函数/类型：
//   - Input / findingView：报告输入与发现的渲染视图数据结构。
//   - Markdown：根据 Input 渲染报告 Markdown（按场景分流）。
//   - parseFinding / nz：把图节点解析为发现视图并提供空值兜底。
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"vermilion/db"
)

// Input bundles what the report needs.
type Input struct {
	Title       string
	Goal        string
	GeneratedAt time.Time
	AssetCounts map[string]int
	Findings    []*db.Node
	AssetMode   string // 场景（pentest/vuln_research/code_audit/binary_audit），决定报告标题与结构
}

// sceneTitles 把资产模式映射到报告标题。
var sceneTitles = map[string]string{
	"pentest":       "渗透测试报告",
	"vuln_research": "漏洞挖掘报告",
	"code_audit":    "代码安全审计报告",
	"binary_audit":  "软件安全审计报告",
}

// sevLabel 严重度 → 中文档位（与 srm 报告等级口径一致）。
var sevLabel = map[string]string{
	"critical": "严重",
	"high":     "高危",
	"medium":   "中危",
	"low":      "低危",
	"info":     "信息",
	"":         "未分级",
}

// sevOrder 定义等级分组的固定顺序。
var sevOrder = []string{"critical", "high", "medium", "low", "info", ""}

type findingView struct {
	VulnClass      string
	Name           string
	Severity       string
	Summary        string
	PoC            string
	WarningSignal  string
	WarningLabel   string
	TargetEndpoint *db.FindingTargetEndpoint
}

func parseFinding(n *db.Node, warnings map[int64]string) findingView {
	var p struct {
		VulnClass      string                    `json:"vulnclass"`
		Name           string                    `json:"name"`
		Severity       string                    `json:"severity"`
		Summary        string                    `json:"summary"`
		TargetEndpoint *db.FindingTargetEndpoint `json:"target_endpoint"`
		Evidence       struct {
			PoC string `json:"poc"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return findingView{
		VulnClass: p.VulnClass, Name: p.Name, Severity: p.Severity, Summary: p.Summary, PoC: p.Evidence.PoC,
		WarningSignal: warnings[n.ID], TargetEndpoint: p.TargetEndpoint,
		WarningLabel: "",
	}
}

var honeypotWarningLabels = map[string]string{
	"operator_review": "操作员复核", "deception_fingerprint": "诱饵指纹", "interaction_trap": "交互陷阱",
	"malicious_file_delivery": "恶意文件投递", "inconsistent_service": "服务行为不一致",
	"corroborated_behavior": "独立行为证据", "service_observation": "已记录端点处置",
}

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "": 5}

// Markdown renders the report.
func Markdown(in Input) string {
	fs := make([]findingView, 0, len(in.Findings))
	for _, n := range in.Findings {
		fs = append(fs, parseFinding(n))
	}
	sort.SliceStable(fs, func(i, j int) bool { return sevRank[fs[i].Severity] < sevRank[fs[j].Severity] })

	whitebox := in.AssetMode == "code_audit" || in.AssetMode == "binary_audit"
	var b strings.Builder
	if whitebox {
		renderWhitebox(&b, in, fs)
	} else {
		renderBasic(&b, in, fs)
	}
	return b.String()
}

// renderWhitebox 按正式代码审计报告模板结构渲染（代码审计 / 软件安全审计）。
func renderWhitebox(b *strings.Builder, in Input, fs []findingView) {
	title := sceneTitles[in.AssetMode]
	if title == "" {
		title = "代码安全审计报告"
	}
	fmt.Fprintf(b, "# %s — %s\n\n", title, nz(in.Title, "未命名项目"))
	fmt.Fprintf(b, "- **审计对象**：%s\n", nz(in.Title, "（未指定）"))
	fmt.Fprintf(b, "- **审计目标**：%s\n", nz(in.Goal, "（未指定）"))
	fmt.Fprintf(b, "- **生成时间**：%s\n\n", in.GeneratedAt.Format("2006-01-02 15:04:05"))

	// 一、审计背景和目标
	fmt.Fprintf(b, "## 一、审计背景和目标\n\n")
	fmt.Fprintf(b, "%s\n\n", nz(in.Goal, "对目标源码做授权代码安全审计，识别可被外部利用的代码缺陷，定位漏洞位置，并给出整改建议。"))

	// 二、项目概述
	fmt.Fprintf(b, "## 二、项目概述\n\n")
	fmt.Fprintf(b, "### 2.1 审计对象\n\n%s\n\n", nz(in.Title, "（未指定）"))
	fmt.Fprintf(b, "### 2.2 漏洞定级标准\n\n")
	fmt.Fprintf(b, "风险值 = 影响程度（R）× 0.40 + 被利用难易程度（I）× 0.35 + 可控性（C）× 0.25\n\n")

	// 等级统计 / 分类统计
	sevCount, classCount := summarize(fs)
	fmt.Fprintf(b, "### 2.3 等级统计\n\n")
	fmt.Fprintf(b, "| 等级 | 数量 |\n|---|---|\n")
	for _, s := range sevOrder {
		if c, ok := sevCount[s]; ok && c > 0 {
			fmt.Fprintf(b, "| %s | %d |\n", sevLabel[s], c)
		}
	}
	fmt.Fprintf(b, "| **合计** | **%d** |\n\n", len(fs))
	if len(classCount) > 0 {
		fmt.Fprintf(b, "### 2.4 分类统计\n\n")
		fmt.Fprintf(b, "| 漏洞分类 | 数量 |\n|---|---|\n")
		var classes []string
		for c := range classCount {
			classes = append(classes, c)
		}
		sort.Strings(classes)
		for _, c := range classes {
			fmt.Fprintf(b, "| %s | %d |\n", c, classCount[c])
		}
		fmt.Fprintf(b, "\n")
	}

	// 三、审计结果汇总
	fmt.Fprintf(b, "## 三、审计结果汇总\n\n")
	if len(fs) == 0 {
		fmt.Fprintf(b, "_本次未确认漏洞。_\n\n")
		return
	}
	fmt.Fprintf(b, "共确认 **%d** 个漏洞，按等级分节列出；每条含 编号 / 名称 / 漏洞类别 / 漏洞描述 / 漏洞位置·问题代码·修复建议·PoC。\n\n", len(fs))

	idx := 0
	for _, s := range sevOrder {
		var group []findingView
		for _, f := range fs {
			if strings.ToLower(f.Severity) == s || (s == "" && strings.TrimSpace(f.Severity) == "") {
				group = append(group, f)
			}
		}
		if len(group) == 0 {
			continue
		}
		fmt.Fprintf(b, "### 3.1 %s等级缺陷（%d 条）\n\n", sevLabel[s], len(group))
		// 固定小节号会重复，改为按顺序输出章节号
		_ = idx
		for _, f := range group {
			idx++
			prefix := strings.ToLower(nz(f.Severity, "info"))
			fmt.Fprintf(b, "#### %s-%03d: %s\n\n", prefix, idx, nz(f.Name, nz(f.VulnClass, "未分类")))
			fmt.Fprintf(b, "- **漏洞类别**：%s\n", nz(f.VulnClass, "未分类"))
			fmt.Fprintf(b, "- **危险等级**：%s\n", sevLabel[strings.ToLower(f.Severity)])
			fmt.Fprintf(b, "- **漏洞描述**：%s\n", nz(f.Summary, "（无描述）"))
			if f.PoC != "" {
				fmt.Fprintf(b, "- **漏洞位置 / 问题代码 / 修复建议 / PoC**：\n\n%s\n", f.PoC)
			}
			fmt.Fprintf(b, "\n")
		}
	}

	// 四、审计结论与建议
	fmt.Fprintf(b, "## 四、审计结论与建议\n\n")
	fmt.Fprintf(b, "**审计结论**：本次共确认 %d 个漏洞（", len(fs))
	first := true
	for _, s := range sevOrder {
		if c, ok := sevCount[s]; ok && c > 0 {
			if !first {
				b.WriteString("，")
			}
			fmt.Fprintf(b, "%s %d", sevLabel[s], c)
			first = false
		}
	}
	b.WriteString("）。\n\n")
	fmt.Fprintf(b, "**整改建议**：建议优先修复严重与高危缺陷；中危及低危按业务暴露面与可被利用难易程度排期整改；同类框架级共性问题应统一修复，避免逐点打补丁。\n\n")
}

// renderBasic 非白盒（渗透/漏洞挖掘等）保持精简发现列表。
func renderBasic(b *strings.Builder, in Input, fs []findingView) {
	title := sceneTitles[in.AssetMode]
	if title == "" {
		title = "渗透测试报告"
	}
	fmt.Fprintf(b, "# %s — %s\n\n", title, nz(in.Title, "未命名任务"))
	fmt.Fprintf(b, "- **任务目标**：%s\n", nz(in.Goal, "（未指定）"))
	fmt.Fprintf(b, "- **生成时间**：%s\n\n", in.GeneratedAt.Format("2006-01-02 15:04:05"))

	sevCount, classCount := summarize(fs)
	fmt.Fprintf(b, "## 摘要\n\n")
	fmt.Fprintf(b, "- 确认发现：**%d** 个\n", len(fs))
	if len(sevCount) > 0 {
		fmt.Fprintf(b, "- 严重度分布：")
		first := true
		for _, s := range sevOrder {
			if c, ok := sevCount[s]; ok && c > 0 {
				if !first {
					b.WriteString("，")
				}
				fmt.Fprintf(b, "%s %d", sevLabel[s], c)
				first = false
			}
		}
		b.WriteString("\n")
	}
	if len(classCount) > 0 {
		fmt.Fprintf(b, "- 漏洞分类：")
		var classes []string
		for c := range classCount {
			classes = append(classes, c)
		}
		sort.Strings(classes)
		for i, c := range classes {
			if i > 0 {
				b.WriteString("，")
			}
			fmt.Fprintf(b, "%s %d", c, classCount[c])
		}
		b.WriteString("\n")
	}
	b.WriteString("\n")

	fmt.Fprintf(b, "## 发现\n\n")
	if len(fs) == 0 {
		b.WriteString("_本次未确认漏洞。_\n\n")
		return
	}
	for i, f := range fs {
		fmt.Fprintf(b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), nz(f.Name, nz(f.VulnClass, "未分类")))
		fmt.Fprintf(b, "%s\n\n", nz(f.Summary, ""))
		if f.PoC != "" {
			fmt.Fprintf(b, "**PoC / 证据：**\n\n```\n%s\n```\n\n", f.PoC)
		}
	}
}

// summarize 返回严重度分布与漏洞分类统计。
func summarize(fs []findingView) (sevCount, classCount map[string]int) {
	sevCount = map[string]int{}
	classCount = map[string]int{}
	for _, f := range fs {
		sev := strings.ToLower(f.Severity)
		if sev == "" {
			sev = "info"
		}
		sevCount[sev]++
		cls := f.VulnClass
		if cls == "" {
			cls = "未分类"
		}
		classCount[cls]++
	}
	return sevCount, classCount
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}