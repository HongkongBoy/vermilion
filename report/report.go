<<<<<<< ours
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
	VulnClass string
	Name      string
	Severity  string
	Summary   string
	PoC       string
}

func parseFinding(n *db.Node) findingView {
	var p struct {
		VulnClass string `json:"vulnclass"`
		Name      string `json:"name"`
		Severity  string `json:"severity"`
		Summary   string `json:"summary"`
		Evidence  struct {
			PoC string `json:"poc"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return findingView{p.VulnClass, p.Name, p.Severity, p.Summary, p.Evidence.PoC}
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
=======
// Package report renders a deliverable Markdown report from the exploration
// graph: confirmed findings (with severity/evidence) (docs §15 P5).
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/wpsec/ARTEX-local/db"
)

// Input bundles what the report needs.
type Input struct {
	Title                      string
	Goal                       string
	GeneratedAt                time.Time
	TaskID                     int64
	FirstRunAt                 int64
	IsolationEnabled           bool
	AssetCounts                map[string]int
	Findings                   []*db.Node
	SuppressedHoneypotFindings []*db.Node
	UnlistedFindingCount       int
	HasOlderFindings           bool
	HoneypotWarningSignals     map[int64]string
	HoneypotWarningLabels      map[int64]string
	HoneypotSignals            []HoneypotSignal
	HoneypotCaptures           []HoneypotCapture
}

type HoneypotSignal struct {
	RiskID                 int64
	Label                  string
	Endpoint               string
	EndpointKey            string
	Signal                 string
	Source                 string
	Confidence             string
	Status                 string
	ProbeStatus            string
	ProbeAttempts          int
	ProbeErrorClass        string
	AssessmentState        string
	Assessment             string
	AssessmentFailureClass string
	Reason                 string
	UpdatedAt              time.Time
	// 合并值只用于端点统计，展示时保留原始行以免拼接不同线索的采集和评估。
	Records []HoneypotSignal
}

type HoneypotCapture struct {
	Label           string
	RuleID          string
	Reason          string
	Host            string
	Port            int
	Paths           []HoneypotCapturePath
	EventCount      int
	FirstSeen       time.Time
	LastSeen        time.Time
	ActivityCount   int
	WorkersAndTools []HoneypotCaptureWorker
}

type HoneypotCapturePath struct {
	Path        string
	Occurrences int
}

type HoneypotCaptureWorker struct {
	Worker string
	Tool   string
	Calls  int
}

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

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "": 4}

// Markdown renders the report.
func Markdown(in Input) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# 安全测试报告 — %s\n\n", nz(in.Title, "未命名任务"))
	if in.TaskID > 0 {
		fmt.Fprintf(&b, "- 任务编号 #%d\n", in.TaskID)
		mode := "关闭"
		if in.IsolationEnabled {
			mode = "开启"
		}
		fmt.Fprintf(&b, "- 任务隔离配置为%s。实际隔离状态须核对运行记录。\n", mode)
		if in.FirstRunAt > 0 {
			fmt.Fprintf(&b, "- 首次运行时间 %s\n", time.Unix(in.FirstRunAt, 0).UTC().Format(time.RFC3339))
		} else {
			b.WriteString("- 缺少首次运行记录，无法确认任务是否已执行。\n")
		}
	}
	fmt.Fprintf(&b, "- **任务目标**：%s\n", nz(in.Goal, "（未指定）"))
	fmt.Fprintf(&b, "- **生成时间**：%s\n\n", in.GeneratedAt.Format("2006-01-02 15:04:05"))

	// summary
	fmt.Fprintf(&b, "## 摘要\n\n")
	if len(in.Findings) > 0 {
		fmt.Fprintf(&b, "- 纳入报告的发现：**%d** 个\n", len(in.Findings))
	}
	if in.HasOlderFindings {
		loaded := len(in.Findings) + len(in.SuppressedHoneypotFindings) + in.UnlistedFindingCount
		fmt.Fprintf(&b, "- **范围受限**。本报告仅读取最近 **%d** 条发现记录，更早的记录未计入本节统计。\n", loaded)
	}
	if len(in.SuppressedHoneypotFindings) > 0 || in.UnlistedFindingCount > 0 {
		fmt.Fprintf(&b, "- 已读取的记录中，另有 **%d** 条仅展示标题，**%d** 条未列入报告。\n", len(in.SuppressedHoneypotFindings), in.UnlistedFindingCount)
	}
	b.WriteString("- **本任务关联资产** ")
	switch {
	case in.AssetCounts == nil:
		b.WriteString("统计不可用")
	case len(in.AssetCounts) == 0:
		b.WriteString("暂无关联记录")
	default:
		var types []string
		for t := range in.AssetCounts {
			types = append(types, t)
		}
		sort.Strings(types)
		for i, t := range types {
			if i > 0 {
				b.WriteString("、")
			}
			fmt.Fprintf(&b, "%s %d", t, in.AssetCounts[t])
		}
	}
	b.WriteString("\n- 资产关联记录不能证明已访问或验证这些资产。\n\n")

	// findings
	fmt.Fprintf(&b, "## 发现\n\n")
	if len(in.Findings) == 0 {
		if in.HasOlderFindings || in.UnlistedFindingCount > 0 {
			b.WriteString("_本报告未列出可交付的确认漏洞。部分记录未纳入，无法据此判断整个任务的结果。_\n\n")
		} else if len(in.SuppressedHoneypotFindings) > 0 {
			b.WriteString("_当前记录仅展示标题，无法据此判断验证结果。_\n\n")
		} else {
			b.WriteString("_当前报告没有发现记录，无法据此判断测试覆盖范围或漏洞数量。_\n\n")
		}
	} else {
		fs := make([]findingView, 0, len(in.Findings))
		for _, n := range in.Findings {
			finding := parseFinding(n, in.HoneypotWarningSignals)
			finding.WarningLabel = in.HoneypotWarningLabels[n.ID]
			fs = append(fs, finding)
		}
		sort.SliceStable(fs, func(i, j int) bool { return sevRank[fs[i].Severity] < sevRank[fs[j].Severity] })
		for i, f := range fs {
			name := nz(f.Name, nz(f.VulnClass, "未分类"))
			if f.WarningSignal != "" {
				name = nz(f.WarningLabel, "【疑似蜜罐】") + name
			}
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), name)
			if endpoint := f.TargetEndpoint; endpoint != nil && endpoint.AssetID > 0 && endpoint.Port > 0 &&
				endpoint.Port <= 65535 && (endpoint.Scheme == "http" || endpoint.Scheme == "https" || endpoint.Scheme == "tcp") {
				fmt.Fprintf(&b, "端点归属：资产 #%d · %s/%d\n\n", endpoint.AssetID, endpoint.Scheme, endpoint.Port)
			} else {
				b.WriteString("端点归属：缺少可靠的结构化端点记录。\n\n")
			}
			if reason := honeypotWarningLabels[f.WarningSignal]; reason != "" {
				fmt.Fprintf(&b, "蜜罐标记依据：%s。\n\n", reason)
			}
			fmt.Fprintf(&b, "%s\n\n", nz(f.Summary, ""))
			if f.PoC != "" {
				b.WriteString("**PoC / 证据：**\n\n")
				writeEvidenceBlock(&b, f.PoC)
			}
		}
	}
	if len(in.SuppressedHoneypotFindings) > 0 {
		b.WriteString("## 蜜罐风险发现（仅保留标题）\n\n")
		b.WriteString("以下发现的详情已隐藏，仅保留标题供审计。\n\n")
		for i, n := range in.SuppressedHoneypotFindings {
			f := parseFinding(n, in.HoneypotWarningSignals)
			f.WarningLabel = in.HoneypotWarningLabels[n.ID]
			name := nz(f.Name, nz(f.VulnClass, "未分类"))
			if f.WarningSignal != "" {
				name = nz(f.WarningLabel, "【疑似蜜罐】") + name
			}
			fmt.Fprintf(&b, "### %d. %s\n\n", i+1, name)
		}
	}
	writeHoneypotSections(&b, in.HoneypotSignals, in.HoneypotCaptures)

	return b.String()
}

func writeHoneypotSections(b *strings.Builder, signals []HoneypotSignal, captures []HoneypotCapture) {
	b.WriteString("## 蜜罐线索\n\n")
	if len(signals) == 0 {
		b.WriteString("_没有可用于统计的任务端点候选。_\n\n")
	} else {
		marked, normal, manuallyResolved, failed, assessmentFailed := 0, 0, 0, 0, 0
		for _, signal := range signals {
			switch signal.Label {
			case "【蜜罐】", "【疑似蜜罐】", "【曾规避蜜罐】", "【已解除蜜罐线索】":
				marked++
			case "【正常服务解释】":
				normal++
			case "【人工解除】":
				manuallyResolved++
			}
			if signal.ProbeStatus == "failed" {
				failed++
			}
			if signal.AssessmentState == "failed" || signal.AssessmentFailureClass != "" {
				assessmentFailed++
			}
		}
		rate := float64(marked) * 100 / float64(len(signals))
		fmt.Fprintf(b, "按服务端点去重后共 **%d** 个候选，其中 **%d** 个曾被标记为蜜罐或疑似蜜罐，**%d** 个未形成标记。候选端点标记占比为 **%.1f%%**。普通服务解释 **%d** 个，人工解除 **%d** 个，核验采集失败 **%d** 个，LLM 评估失败 **%d** 个。弱线索和证据不足项仍保留。\n\n", len(signals), marked, len(signals)-marked, rate, normal, manuallyResolved, failed, assessmentFailed)
		b.WriteString("_分母仅包括已登记的候选端点，分子包含疑似标记。评估实际识别率需对照独立核实的完整样本。_\n\n")
		b.WriteString("未收到响应不能证明目标不可达或应用层后端不可用。正常服务解释不能证明服务为真实实现。\n\n")
		for _, signal := range signals {
			fmt.Fprintf(b, "### %s%s\n\n", signal.Label, signal.Endpoint)
			rows := signal.Records
			if len(rows) == 0 {
				rows = []HoneypotSignal{signal}
			}
			for i, row := range rows {
				if row.RiskID > 0 {
					fmt.Fprintf(b, "#### 线索 #%d\n\n", row.RiskID)
				} else if len(rows) > 1 {
					fmt.Fprintf(b, "#### 记录 %d\n\n", i+1)
				}
				writeHoneypotRecord(b, row)
				b.WriteString("\n")
			}
		}
	}

	b.WriteString("## 敏感蜜罐捕获交互\n\n")
	if len(captures) == 0 {
		b.WriteString("_未记录到敏感蜜罐捕获 API 拦截事件。_\n\n")
		return
	}
	for _, capture := range captures {
		fmt.Fprintf(b, "### %s%s:%d\n\n", capture.Label, capture.Host, capture.Port)
		fmt.Fprintf(b, "- **规则**：%s — %s\n", capture.RuleID, capture.Reason)
		fmt.Fprintf(b, "- **拦截频次**：%d 次", capture.EventCount)
		if !capture.FirstSeen.IsZero() {
			fmt.Fprintf(b, "；首次 %s；最近 %s", capture.FirstSeen.Format("2006-01-02 15:04:05 -07:00"), capture.LastSeen.Format("2006-01-02 15:04:05 -07:00"))
		}
		b.WriteString("\n")
		fmt.Fprintf(b, "- **关联 Worker 调用**：%d 次", capture.ActivityCount)
		if len(capture.WorkersAndTools) > 0 {
			parts := make([]string, 0, len(capture.WorkersAndTools))
			for _, worker := range capture.WorkersAndTools {
				parts = append(parts, fmt.Sprintf("%s / %s × %d", worker.Worker, worker.Tool, worker.Calls))
			}
			fmt.Fprintf(b, "（%s）", strings.Join(parts, "、"))
		}
		b.WriteString("\n")
		if len(capture.Paths) == 0 {
			b.WriteString("- **路径**：未能从 Worker 记录中还原；HTTPS CONNECT 的 URL 路径在代理侧不可见\n\n")
		} else {
			paths := make([]string, 0, len(capture.Paths))
			for _, path := range capture.Paths {
				paths = append(paths, fmt.Sprintf("`%s` × %d", path.Path, path.Occurrences))
			}
			fmt.Fprintf(b, "- **请求路径**：%s\n\n", strings.Join(paths, "、"))
		}
	}
}

func writeHoneypotRecord(b *strings.Builder, signal HoneypotSignal) {
	fmt.Fprintf(b, "- **特征**：%s\n", signal.Signal)
	fmt.Fprintf(b, "- **来源 / 置信度 / 状态**：%s / %s / %s\n", nz(signal.Source, "未知"), nz(signal.Confidence, "未知"), nz(signal.Status, "未知"))
	if signal.ProbeStatus != "" {
		fmt.Fprintf(b, "- **核验采集**：%s", honeypotProbeStatusLabel(signal.ProbeStatus))
		if signal.ProbeAttempts > 0 {
			fmt.Fprintf(b, "（尝试 %d 次）", signal.ProbeAttempts)
		}
		if signal.ProbeErrorClass != "" {
			fmt.Fprintf(b, "；错误类别：%s", signal.ProbeErrorClass)
		}
		b.WriteString("\n")
	}
	if signal.AssessmentState == "displayed" {
		if label := honeypotAssessmentLabel(signal.Assessment); label != "" {
			fmt.Fprintf(b, "- **模型评估**：%s\n", label)
		}
	}
	if signal.AssessmentState == "failed" || signal.AssessmentFailureClass != "" {
		b.WriteString("- **LLM 蜜罐评估**：存在失败记录")
		if signal.AssessmentFailureClass != "" {
			fmt.Fprintf(b, "；错误类别：%s", signal.AssessmentFailureClass)
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(b, "- **判定依据**：%s\n", nz(signal.Reason, "尚无可用的正常行为解释"))
	if !signal.UpdatedAt.IsZero() {
		fmt.Fprintf(b, "- **线索时间**：%s\n", signal.UpdatedAt.Format("2006-01-02 15:04:05 -07:00"))
	}
}

func honeypotAssessmentLabel(result string) string {
	switch result {
	case "inconclusive":
		return "无结论"
	case "needs_verification":
		return "需要独立核验"
	case "normal":
		return "正常服务解释（不能证明服务为真实实现）"
	case "suspected":
		return "疑似蜜罐"
	case "confirmed_honeypot":
		return "已确认蜜罐"
	default:
		return ""
	}
}

func honeypotProbeStatusLabel(status string) string {
	switch status {
	case "not_applicable":
		return "不适用"
	case "no_response":
		return "未收到响应，原因未确定"
	case "observed":
		return "已收到服务响应"
	case "failed":
		return "采集失败，不能作为正常或蜜罐的判定依据"
	case "pending":
		return "等待核验"
	case "running":
		return "核验中"
	default:
		return "状态未知"
	}
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
>>>>>>> theirs
