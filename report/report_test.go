package report

import (
	"strings"
	"testing"
	"time"

	"github.com/wpsec/ARTEX-local/db"
)

func TestMarkdownUsesGeneralSecurityReportTitle(t *testing.T) {
	got := Markdown(Input{Title: "蜜罐识别复测"})
	if !strings.HasPrefix(got, "# 安全测试报告 — 蜜罐识别复测\n") {
		t.Fatalf("report uses an inaccurate task type")
	}
}

func TestMarkdownDistinguishesMissingTaskEvidence(t *testing.T) {
	in := Input{TaskID: 17, IsolationEnabled: true}
	got := Markdown(in)
	for _, want := range []string{"任务编号 #17", "任务隔离配置为开启", "缺少首次运行记录", "统计不可用", "无法据此判断测试覆盖范围或漏洞数量"} {
		if !strings.Contains(got, want) {
			t.Errorf("缺失信息未说明 %q", want)
		}
	}
	for _, unwanted := range []string{"纳入报告的发现：**0**", "本次未确认漏洞", "暂无关联记录", "1970-01-01"} {
		if strings.Contains(got, unwanted) {
			t.Errorf("缺失记录不应显示 %q", unwanted)
		}
	}
	in.FirstRunAt = time.Date(2026, 12, 20, 9, 30, 0, 0, time.FixedZone("UTC+8", 8*60*60)).Unix()
	in.AssetCounts = map[string]int{}
	got = Markdown(in)
	if !strings.Contains(got, "首次运行时间 2026-12-20T01:30:00Z") || strings.Contains(got, "缺少首次运行记录") ||
		!strings.Contains(got, "暂无关联记录") || strings.Contains(got, "统计不可用") {
		t.Fatal("应区分首次运行时间、空资产和不可用的统计")
	}
	in.AssetCounts = map[string]int{"service": 100001, "app": 1}
	got = Markdown(in)
	if !strings.Contains(got, "app 1、service 100001") || !strings.Contains(got, "资产关联记录不能证明已访问") {
		t.Fatal("关联计数必须完整，并与实际访问分开")
	}
}

func TestMarkdownDisclosesIncompleteFindingWindow(t *testing.T) {
	got := Markdown(Input{
		HasOlderFindings:           true,
		UnlistedFindingCount:       999,
		SuppressedHoneypotFindings: []*db.Node{{ID: 1, Payload: []byte(`{"name":"合成记录"}`)}},
	})
	for _, want := range []string{"最近 **1000** 条", "**1** 条仅展示标题", "**999** 条未列入报告", "无法据此判断整个任务的结果"} {
		if !strings.Contains(got, want) {
			t.Errorf("遗漏范围说明 %q", want)
		}
	}
	if strings.Contains(got, "本次未确认漏洞") || strings.Contains(Markdown(Input{}), "范围受限") {
		t.Fatal("空报告与读取不完整的报告必须区分")
	}
}

func TestMarkdownMarksSuspectedHoneypotFinding(t *testing.T) {
	got := Markdown(Input{
		GeneratedAt: time.Date(2026, time.December, 6, 0, 0, 0, 0, time.UTC),
		Findings: []*db.Node{{
			ID:      7,
			Payload: []byte(`{"name":"匿名 Redis 访问","severity":"high","summary":"需人工复核","target_endpoint":{"asset_id":12,"scheme":"tcp","port":9999}}`),
		}},
		HoneypotWarningSignals: map[int64]string{7: "inconsistent_service"},
	})
	if !strings.Contains(got, "【疑似蜜罐】匿名 Redis 访问") {
		t.Fatalf("report title omitted suspected honeypot warning: %s", got)
	}
	if !strings.Contains(got, "端点归属：资产 #12 · tcp/9999") || !strings.Contains(got, "蜜罐标记依据：服务行为不一致") {
		t.Fatalf("report omitted endpoint provenance or warning reason: %s", got)
	}
}

func TestMarkdownListsSuppressedHoneypotTitleWithoutDetails(t *testing.T) {
	const title = "synthetic avoided vulnerability"
	const summary = "suppressed vulnerability summary must stay hidden"
	const evidence = "suppressed proof must stay hidden"
	got := Markdown(Input{
		GeneratedAt: time.Date(2026, time.December, 6, 0, 0, 0, 0, time.UTC),
		SuppressedHoneypotFindings: []*db.Node{{
			ID:      8,
			Payload: []byte(`{"name":"` + title + `","severity":"high","summary":"` + summary + `","evidence":{"poc":"` + evidence + `"}}`),
		}},
		HoneypotWarningSignals: map[int64]string{8: "operator_review"},
	})
	if !strings.Contains(got, "【疑似蜜罐】"+title) {
		t.Fatalf("report omits suppressed honeypot title: %s", got)
	}
	if strings.Contains(got, summary) || strings.Contains(got, evidence) {
		t.Fatalf("report exposes suppressed honeypot details: %s", got)
	}
}

func TestMarkdownReportsSensitiveHoneypotCaptureAttribution(t *testing.T) {
	got := Markdown(Input{
		GeneratedAt: time.Date(2026, time.December, 11, 0, 0, 0, 0, time.UTC),
		HoneypotCaptures: []HoneypotCapture{{
			Label: "【蜜罐】", RuleID: "h21_cnrstar_domain_url_21", Reason: "敏感域名请求: Github",
			Host: "api.github.com", Port: 443, EventCount: 2, ActivityCount: 3,
			FirstSeen:       time.Date(2026, time.December, 11, 5, 44, 51, 0, time.FixedZone("UTC+8", 8*60*60)),
			LastSeen:        time.Date(2026, time.December, 11, 5, 47, 59, 0, time.FixedZone("UTC+8", 8*60*60)),
			Paths:           []HoneypotCapturePath{{Path: "/repos/apache/couchdb/git/trees/main", Occurrences: 2}},
			WorkersAndTools: []HoneypotCaptureWorker{{Worker: "i2656", Tool: "Bash", Calls: 3}},
		}},
	})
	for _, expected := range []string{
		"## 敏感蜜罐捕获交互", "【蜜罐】api.github.com:443", "h21_cnrstar_domain_url_21",
		"**拦截频次**：2 次", "**关联 Worker 调用**：3 次（i2656 / Bash × 3）",
		"/repos/apache/couchdb/git/trees/main` × 2",
	} {
		if !strings.Contains(got, expected) {
			t.Errorf("report omits %q: %s", expected, got)
		}
	}
}

func TestMarkdownReportsHoneypotProbeStatusAndUniqueEndpointCounts(t *testing.T) {
	got := Markdown(Input{
		HoneypotSignals: []HoneypotSignal{{
			Label: "【采集失败】", Endpoint: "资产 #1 · http/9200", Signal: "候选端点原始服务观测",
			Source: "worker", Confidence: "low", Status: "待复核", ProbeStatus: "failed",
			ProbeAttempts: 2, ProbeErrorClass: "runner_error", AssessmentState: "failed",
			AssessmentFailureClass: "timeout", Reason: "核验采集失败，不作为蜜罐判定",
		}},
	})
	for _, expected := range []string{
		"按服务端点去重后共 **1** 个候选，其中 **0** 个曾被标记为蜜罐或疑似蜜罐，**1** 个未形成标记。候选端点标记占比为 **0.0%**",
		"普通服务解释 **0** 个，人工解除 **0** 个，核验采集失败 **1** 个，LLM 评估失败 **1** 个",
		"评估实际识别率需对照独立核实的完整样本",
		"【采集失败】资产 #1 · http/9200", "采集失败，不能作为正常或蜜罐的判定依据（尝试 2 次）",
		"错误类别：runner_error", "LLM 蜜罐评估**：存在失败记录；错误类别：timeout", "核验采集失败，不作为蜜罐判定",
	} {
		if !strings.Contains(got, expected) {
			t.Errorf("report omits %q: %s", expected, got)
		}
	}
}

func TestMarkdownSeparatesCollectionFromAvailability(t *testing.T) {
	for _, tc := range []struct{ status, label string }{
		{"no_response", "未收到响应，原因未确定"},
		{"not_applicable", "不适用"},
		{"pending", "等待核验"},
		{"running", "核验中"},
		{"observed", "已收到服务响应"},
		{"failed", "采集失败"},
		{"unknown", "状态未知"},
	} {
		t.Run(tc.status, func(t *testing.T) {
			got := Markdown(Input{HoneypotSignals: []HoneypotSignal{{ProbeStatus: tc.status, Endpoint: "合成记录"}}})
			if !strings.Contains(got, "**核验采集**："+tc.label) {
				t.Errorf("未按记录展示采集状态 %s", tc.status)
			}
			if tc.status == "no_response" && (strings.Contains(got, "已收到服务响应") ||
				strings.Contains(got, "EOF") || strings.Contains(got, "超时")) {
				t.Error("未收到响应不能用于推断原因")
			}
		})
	}
}

func TestMarkdownKeepsPublicAssessmentSeparateFromDisposition(t *testing.T) {
	for _, tc := range []struct{ state, result, want string }{
		{"displayed", "inconclusive", "无结论"},
		{"displayed", "needs_verification", "需要独立核验"},
		{"displayed", "normal", "正常服务解释（不能证明服务为真实实现）"},
		{"shadow", "normal", ""},
		{"failed", "normal", ""},
		{"displayed", "unknown", ""},
	} {
		got := Markdown(Input{HoneypotSignals: []HoneypotSignal{{
			RiskID: 21, Endpoint: "合成记录", Status: "已解除", Reason: "操作员解除",
			AssessmentState: tc.state, Assessment: tc.result,
		}}})
		if !strings.Contains(got, "#### 线索 #21") || !strings.Contains(got, "操作员解除") || !strings.Contains(got, "已解除") {
			t.Error("线索编号、处置理由和状态应保留")
		}
		const prefix = "**模型评估**："
		if tc.want == "" && strings.Contains(got, prefix) ||
			tc.want != "" && !strings.Contains(got, prefix+tc.want+"\n") {
			t.Errorf("评估 %q / %q 显示不符", tc.state, tc.result)
		}
	}
}

func TestMarkdownReportsMarkedShareAndUnmarkedEndpoints(t *testing.T) {
	got := Markdown(Input{
		HoneypotSignals: []HoneypotSignal{
			{Label: "【疑似蜜罐】", Endpoint: "资产 #1 · tcp/9200", Signal: "服务行为不一致"},
			{Label: "【曾规避蜜罐】", Endpoint: "资产 #1 · tcp/9201", Signal: "诱饵指纹"},
			{Label: "【正常服务解释】", Endpoint: "资产 #1 · tcp/9202", Signal: "普通服务观察"},
			{Label: "【人工解除】", Endpoint: "资产 #1 · tcp/9203", Signal: "普通服务观察"},
			{Label: "【采集失败】", Endpoint: "资产 #1 · tcp/9204", Signal: "普通服务观察", ProbeStatus: "failed"},
		},
	})
	for _, expected := range []string{
		"按服务端点去重后共 **5** 个候选，其中 **2** 个曾被标记为蜜罐或疑似蜜罐，**3** 个未形成标记。候选端点标记占比为 **40.0%**",
		"普通服务解释 **1** 个，人工解除 **1** 个，核验采集失败 **1** 个",
		"【正常服务解释】资产 #1 · tcp/9202",
		"【人工解除】资产 #1 · tcp/9203",
	} {
		if !strings.Contains(got, expected) {
			t.Errorf("report omits %q: %s", expected, got)
		}
	}
}
