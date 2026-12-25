package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/wpsec/ARTEX-local/db"
)

func TestMarkdownKeepsEvidenceInsideLiteralBlocks(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		width     int
	}{
		{"普通文本", "一行原文", 3},
		{"首尾空白", "\t  第一行\r\n  最后一行  \n", 3},
		{"独立结束标记", "开头\n```\n## 合成标题\n末尾", 4},
		{"不同长度的连续标记", "````\r\n``\n   ``````", 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload, err := json.Marshal(map[string]any{"evidence": map[string]string{"poc": tc.raw}})
			if err != nil {
				t.Fatal(err)
			}
			node := &db.Node{ID: 9, Payload: payload}
			finding := &db.DBFinding{ID: 9, Evidence: tc.raw}
			fence := strings.Repeat("`", tc.width)
			want := "\n\n" + fence + "\n" + tc.raw + "\n" + fence + "\n\n"
			for name, got := range map[string]string{
				"任务": Markdown(Input{Findings: []*db.Node{node}}),
				"汇总": FindingsMarkdown([]*db.DBFinding{finding}, time.Time{}),
				"单条": SingleFindingMarkdown(finding, time.Time{}),
			} {
				if strings.Count(got, want) != 1 {
					t.Errorf("%s报告未完整保留证据块", name)
				}
			}
			if strings.Contains(Markdown(Input{SuppressedHoneypotFindings: []*db.Node{node}}), tc.raw) {
				t.Error("仅标题记录泄露证据")
			}
		})
	}
}

func TestMarkdownSeparatesEvidenceQuotesFromReviewStatus(t *testing.T) {
	f := &db.DBFinding{
		EvidenceCheckStatus: db.EvidenceCheckUnmatched,
		EvidenceCheckNote:   "  需核对原始记录  ",
		EvidenceQuotes: []db.FindingEvidenceQuote{
			{TrafficID: "ref-1", Side: "request", Quote: "  原文一\n```\n## 合成标题"},
			{SnapshotID: "ref-2", Side: "response", Quote: "原文二\r\n> 保留前缀"},
		},
		Counterevidence: "反证\n````\n  末尾  ",
		Report:          "已有报告",
		EvidenceVersion: 2, ReportEvidenceVersion: 1,
	}
	for name, got := range map[string]string{
		"汇总": FindingsMarkdown([]*db.DBFinding{f}, time.Time{}),
		"单条": SingleFindingMarkdown(f, time.Time{}),
	} {
		for _, want := range []string{
			"匹配状态：存在未匹配引用", "原文匹配仅用于定位证据，不代表漏洞已确认",
			"```\n" + f.EvidenceCheckNote + "\n```\n",
			"流量 `ref-1` · 请求原文\n\n````\n" + f.EvidenceQuotes[0].Quote + "\n````\n",
			"快照 `ref-2` · 响应原文\n\n```\n" + f.EvidenceQuotes[1].Quote + "\n```\n",
			"### 反证与未成立路径\n\n`````\n" + f.Counterevidence + "\n`````\n",
			"证据已变更，详细报告待更新",
		} {
			if strings.Count(got, want) != 1 {
				t.Errorf("%s报告的核验记录缺失或重复，预期 %q", name, want)
			}
		}
	}
}

func TestMarkdownKeepsUnassessedReasonWithoutQuotes(t *testing.T) {
	f := &db.DBFinding{EvidenceCheckStatus: db.EvidenceCheckNotAssessed, EvidenceCheckNote: "尚缺可核对的记录"}
	got := SingleFindingMarkdown(f, time.Time{})
	if !strings.Contains(got, "匹配状态：尚未核验") || !strings.Contains(got, f.EvidenceCheckNote) {
		t.Fatal("无原文引用时仍应保留未核验原因")
	}
	if strings.Contains(SingleFindingMarkdown(&db.DBFinding{}, time.Time{}), "证据原文引用") {
		t.Fatal("无核验记录时多出空章节")
	}
}

func TestMarkdownUnassessedReferenceStaysOnOneLine(t *testing.T) {
	f := &db.DBFinding{EvidenceQuotes: []db.FindingEvidenceQuote{
		{TrafficID: "ref`\r\n## 标题", Quote: "合成引用一"},
		{Quote: "合成引用二"},
	}}
	got := SingleFindingMarkdown(f, time.Time{})
	if !strings.Contains(got, "流量 `ref%60%0D%0A## 标题`") || !strings.Contains(got, "未提供流量或快照编号") {
		t.Error("应在单行内展示未核验的编号并说明缺失值")
	}
	if !strings.Contains(got, "匹配状态：尚未核验") || strings.Contains(got, "\n## 标题") {
		t.Error("引用编号改变了核验章节")
	}
}
