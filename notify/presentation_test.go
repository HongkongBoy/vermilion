package notify

import (
	"strings"
	"testing"
)

func TestCompactVulnerabilityNotificationFormat(t *testing.T) {
	item := Item{
		EventKind: EventFindingCreated,
		Name:      "用户管理接口可越权删除",
		Severity:  "high",
		CVSSScore: "7.2",
		Summary:   "低权限用户可删除其他用户。",
		Assets:    []string{"target.example.com"},
		DetailURL: "https://artex.example/findings/1",
	}
	message := Message{Items: []Item{item}, HomeURL: "https://artex.example"}

	markdown, kept := markdownBody(message, 0)
	if kept != 1 {
		t.Fatalf("单条漏洞通知应保留 1 条，得到 %d", kept)
	}
	for _, want := range []string{"[高危] 用户管理接口可越权删除", "目标：target.example.com", "CVSS 4.0：7.2", "描述", "低权限用户可删除其他用户。"} {
		if !strings.Contains(markdown, want) {
			t.Errorf("Markdown 缺少 %q：%s", want, markdown)
		}
	}
	if !strings.Contains(markdown, "查看详情：[打开]("+item.DetailURL+")") {
		t.Errorf("Markdown 缺少配置的详情回链：%s", markdown)
	}
	for _, unwanted := range []string{"类型", "状态变更", "在平台中查看全部"} {
		if strings.Contains(markdown, unwanted) {
			t.Errorf("Markdown 不应包含 %q：%s", unwanted, markdown)
		}
	}

	telegram, _ := telegramHTML(message)
	if !strings.Contains(telegram, "[高危] 用户管理接口可越权删除") || !strings.Contains(telegram, "目标：target.example.com") || !strings.Contains(telegram, "CVSS 4.0：7.2") {
		t.Errorf("Telegram 格式不正确：%s", telegram)
	}
	if strings.Contains(telegram, "查看详情") {
		t.Errorf("Telegram 不应包含详情回链：%s", telegram)
	}

	html := htmlBody(message, 0)
	if !strings.Contains(html, "[高危] 用户管理接口可越权删除") || !strings.Contains(html, "目标：target.example.com") || !strings.Contains(html, "CVSS 4.0：7.2") {
		t.Errorf("邮件格式不正确：%s", html)
	}
	if strings.Contains(html, "查看详情") {
		t.Errorf("邮件不应包含详情回链：%s", html)
	}

	feishu := feishuItemLines(item)
	if !strings.Contains(feishu, "[高危] 用户管理接口可越权删除") || !strings.Contains(feishu, "目标：target.example.com") || !strings.Contains(feishu, "CVSS 4.0：7.2") {
		t.Errorf("飞书格式不正确：%s", feishu)
	}
}

func TestIncompleteFindingNotificationDoesNotShowPendingCVSS(t *testing.T) {
	item := Item{
		EventKind: EventFindingCreated,
		Name:      "报告仍在生成",
		Severity:  "high",
		Assets:    []string{"target.example.com"},
		Summary:   "报告生成中。",
	}
	message := Message{Items: []Item{item}}
	markdown, _ := markdownBody(message, 0)
	telegram, _ := telegramHTML(message)
	html := htmlBody(message, 0)
	feishu := feishuItemLines(item)
	for _, output := range []string{markdown, telegram, html, feishu} {
		if strings.Contains(output, "待评估") || strings.Contains(output, "CVSS 4.0") {
			t.Errorf("未完成评估的消息不应渲染 CVSS 占位：%s", output)
		}
		if !strings.Contains(output, "目标：target.example.com") {
			t.Errorf("漏洞通知缺少目标：%s", output)
		}
	}
	webhook, err := renderWebhookBody("", message)
	if err != nil {
		t.Fatalf("渲染默认 Webhook 模板失败: %v", err)
	}
	if !strings.Contains(webhook, `"targets": ["target.example.com"]`) || strings.Contains(webhook, "待评估") {
		t.Errorf("Webhook 应包含目标且不暴露待评估占位：%s", webhook)
	}
}

func TestHoneypotNotificationUsesExactServiceEndpoint(t *testing.T) {
	item := Item{
		EventKind:         EventTaskHoneypotDetected,
		Name:              "任意名称不应覆盖固定告警标题",
		Severity:          "critical",
		HoneypotEndpoints: []string{"tcp://192.168.10.205:6379"},
		Summary:           "根据蜜罐线索，证实该资产为 Redis 蜜罐服务，高交互，已隔离。",
	}
	message := Message{Items: []Item{item}}
	if title := markdownTitle(message); title != "[蜜罐告警] 发现蜜罐服务" {
		t.Fatalf("蜜罐标题=%q", title)
	}
	markdown, _ := markdownBody(message, 0)
	for _, want := range []string{"[蜜罐告警] 发现蜜罐服务", "蜜罐资产：tcp://192.168.10.205:6379", "描述", "Redis 蜜罐服务，高交互，已隔离。"} {
		if !strings.Contains(markdown, want) {
			t.Errorf("蜜罐 Markdown 缺少 %q：%s", want, markdown)
		}
	}
	if strings.Contains(markdown, "CVSS 4.0") {
		t.Errorf("蜜罐告警不应展示 CVSS：%s", markdown)
	}
	if details := telegramItemDetails(item); !strings.Contains(details, "蜜罐资产：tcp://192.168.10.205:6379") {
		t.Errorf("Telegram 蜜罐地址缺失：%s", details)
	}
}

func TestSystemAlertDoesNotPretendToHaveCVSS(t *testing.T) {
	item := Item{EventKind: EventTaskLLMError, Name: "任务因模型服务异常暂停", Severity: "critical", Summary: "请检查模型配置后恢复任务。"}
	body, _ := markdownBody(Message{Items: []Item{item}}, 0)
	if !strings.Contains(body, "[系统告警] 任务因模型服务异常暂停") {
		t.Errorf("系统告警标题不正确：%s", body)
	}
	if strings.Contains(body, "CVSS 4.0") {
		t.Errorf("系统告警不应展示 CVSS：%s", body)
	}
}

func TestCVSS4ScoreFromReport(t *testing.T) {
	vector := "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	content := "# 示例\n\nCVSS 4.0：" + vector + "  评分 7.2（高危）\n"
	if score := CVSS4ScoreFromReport(content, vector); score != "7.2" {
		t.Fatalf("评分=%q，期望 7.2", score)
	}
	if score := CVSS4ScoreFromReport(content, "CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"); score != "" {
		t.Fatalf("向量不匹配不应取分数，得到 %q", score)
	}
	if score := CVSS4ScoreFromReport("CVSS 4.0："+vector+"  评分待复核", vector); score != "" {
		t.Fatalf("待复核不应输出分数，得到 %q", score)
	}
}
