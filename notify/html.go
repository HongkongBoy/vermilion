// html.go：邮件 HTML 正文渲染——内联样式布局的单条/汇总正文、条目与转义。
// 主要函数/类型：
//   - htmlBody / htmlTitle：渲染邮件正文整体与标题。
//   - htmlItem / htmlBatchIntro：渲染单条漏洞卡片与汇总邮件开头的级别分布。
//   - htmlEscape / htmlEscapeAttr / htmlSeverityColor：正文与属性转义、级别强调色。
package notify

import (
	"fmt"
	"strings"
)

// 本文件渲染邮件的 HTML 正文。刻意用内联样式 + 简单表格布局而不是现代 CSS：
// 邮件客户端（尤其 Outlook 与国内企业邮箱）对 <style> 块和 flex/grid 的支持
// 差异极大，内联样式是唯一在各家都能正确显示的写法。

// htmlSeverityColor 返回级别对应的强调色，用于左侧色条与标题。
func htmlSeverityColor(severity string) string {
	switch severity {
	case "critical":
		return "#d32029"
	case "high":
		return "#e8830c"
	case "medium":
		return "#d4b106"
	case "low":
		return "#1677ff"
	default:
		return "#8c8c8c"
	}
}

// htmlTitle 返回邮件主题。
func htmlTitle(m Message) string {
	return markdownTitle(m)
}

// htmlBody 渲染邮件正文 HTML。maxRunes<=0 表示不截断。
func htmlBody(m Message, maxRunes int) string {
	var b strings.Builder
	b.WriteString(`<div style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC','Microsoft YaHei',sans-serif;font-size:14px;color:#262626;line-height:1.6;">`)
	if m.Batch {
		b.WriteString(htmlBatchIntro(m))
		for _, it := range m.Items {
			b.WriteString(htmlItem(it, false))
		}
	} else if len(m.Items) > 0 {
		b.WriteString(htmlItem(m.Items[0], true))
	}
	b.WriteString(`</div>`)
	return TruncateHTML(b.String(), maxRunes)
}

// htmlBatchIntro 渲染汇总邮件开头：条数与级别分布。
func htmlBatchIntro(m Message) string {
	var b strings.Builder
	if m.WindowMinutes > 0 {
		fmt.Fprintf(&b, `<h2 style="font-size:16px;margin:0 0 4px;">近 %d 分钟新增 %d 个漏洞</h2>`, m.WindowMinutes, len(m.Items))
	} else {
		fmt.Fprintf(&b, `<h2 style="font-size:16px;margin:0 0 4px;">新增 %d 个漏洞</h2>`, len(m.Items))
	}
	counts := map[string]int{}
	for _, it := range m.Items {
		counts[it.Severity]++
	}
	var parts []string
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		if n := counts[sev]; n > 0 {
			parts = append(parts, fmt.Sprintf(`<span style="color:%s;font-weight:600;">%s %d</span>`,
				htmlSeverityColor(sev), htmlEscape(SeverityLabel(sev)), n))
		}
	}
	if len(parts) > 0 {
		fmt.Fprintf(&b, `<p style="margin:0 0 12px;">%s</p>`, strings.Join(parts, " &middot; "))
	}
	return b.String()
}

// htmlItem 渲染固定的短通知。邮件与 IM 保持同一字段顺序，收件人不需要在
// 不同渠道重新学习阅读方式。
func htmlItem(it Item, full bool) string {
	color := htmlSeverityColor(it.Severity)
	var b strings.Builder
	if full {
		fmt.Fprintf(&b, `<div style="border-left:4px solid %s;padding:8px 0 8px 12px;margin-bottom:12px;">`, color)
	} else if it.IsFindingNotification() {
		fmt.Fprintf(&b, `<div style="border-left:3px solid %s;padding:4px 0 4px 10px;margin-bottom:8px;">`, color)
	}
	fmt.Fprintf(&b, `<div style="font-weight:600;">%s</div>`, htmlEscape(OneLine(it.NotificationTitle(), 0)))
	if it.IsHoneypotAlert() {
		for _, endpoint := range it.HoneypotEndpoints {
			if endpoint = OneLine(endpoint, 0); endpoint != "" {
				fmt.Fprintf(&b, `<div style="margin-top:8px;">蜜罐资产：%s</div>`, htmlEscape(endpoint))
			}
		}
	} else if it.IsFindingNotification() {
		if len(it.Assets) > 0 {
			fmt.Fprintf(&b, `<div style="margin-top:8px;">目标：%s</div>`, htmlEscape(OneLine(strings.Join(it.Assets, "，"), 0)))
		}
		if it.CVSSScore != "" {
			fmt.Fprintf(&b, `<div style="margin-top:8px;">CVSS 4.0：%s</div>`, htmlEscape(OneLine(it.CVSSScore, 0)))
		}
	}
	description := OneLine(it.Summary, maxSummaryRunes)
	if description == "" {
		description = "暂无描述"
	}
	fmt.Fprintf(&b, `<div style="margin-top:8px;"><b>描述</b></div><div>%s</div>`, htmlEscape(description))
	b.WriteString(`</div>`)
	return b.String()
}

// htmlEscape 转义 HTML 文本内容。漏洞标题与摘要来自被测目标与模型输出，
// 是不可信内容——不转义就等于允许把任意 HTML（含外链图片）注入到邮件里。
func htmlEscape(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	return s
}
