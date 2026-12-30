// finding_evidence.go：漏洞证据规范（v2）的 Agent 侧开关、工具 schema 与提示词。
// 开关打开时 report_finding 必须提交结构化 POC 与 CVSS；旧 finding 保持可读。
package agent

import (
	"encoding/json"
	"strings"
)

// FindingEvidenceV2Enabled is injected by the server from the persisted
// finding_evidence_v2 setting. A missing host/function keeps the requirement off.
var FindingEvidenceV2Enabled func() bool

func findingEvidenceV2Enabled() bool {
	return FindingEvidenceV2Enabled != nil && FindingEvidenceV2Enabled()
}

// IsFindingEvidenceV2Enabled exposes the switch to other packages.
func IsFindingEvidenceV2Enabled() bool { return findingEvidenceV2Enabled() }

const FindingEvidenceGuidance = "\n\n**漏洞证据规范（已开启）**：report_finding 必须同时提交结构化 `poc` 和 `cvss`，两者都是必填。`poc` 需要可复现的 `script`（脚本或完整复现步骤）、`command`（实际执行/发送的命令）、`success_criteria`（如何判定成功）和 `actual_output`（本次实际成功输出）；`filename` 可选。`cvss` 需要 `vector`（CVSS 4.0 或 3.x 基础向量）与 0-10 的 `score`。缺少任一项会被工具拒绝；不得编造输出，必须完成复现后再上报。审核候选时要核对 POC、实际输出与流量证据是否一致，再决定接受、合并或驳回。"

// FindingPOCSchema is the shared structured proof-of-concept tool schema.
func FindingPOCSchema() map[string]any {
	return obj(map[string]any{
		"filename":         str("可选：保存到目标的复现脚本文件名"),
		"script":           str("可复现脚本，或完整的复现步骤/请求序列；不能只写结论"),
		"command":          str("实际执行或发送的复现命令（如 curl、python 脚本命令）"),
		"success_criteria": str("如何判定复现成功（如响应包含某标记、回显固定字符串、命令返回 root 等）"),
		"actual_output":    str("本次实际运行的成功输出片段（必须是实际输出，不能改写或编造）"),
	}, "script", "command", "success_criteria", "actual_output")
}

// FindingCVSSSchema is the shared CVSS input schema.
func FindingCVSSSchema() map[string]any {
	return obj(map[string]any{
		"score":  map[string]any{"type": "number", "minimum": 0, "maximum": 10, "description": "0-10 的 CVSS 基础评分"},
		"vector": str("CVSS 4.0 或 3.x 基础向量，例如 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N"),
	}, "score", "vector")
}

// WithFindingEvidenceRequired clones the schema, ensures the structured
// poc/cvss properties exist and marks them required when evidence-v2 is on.
// The returned schema never aliases the input map, so toggling the setting off
// cannot leave a stale required list behind.
func WithFindingEvidenceRequired(schema map[string]any) map[string]any {
	raw, err := json.Marshal(schema)
	if err != nil {
		return schema
	}
	var next map[string]any
	if json.Unmarshal(raw, &next) != nil {
		return schema
	}
	props, _ := next["properties"].(map[string]any)
	if props == nil {
		props = map[string]any{}
		next["properties"] = props
	}
	props["poc"] = FindingPOCSchema()
	props["cvss"] = FindingCVSSSchema()
	required := make([]any, 0, 8)
	seen := map[string]bool{}
	switch existing := next["required"].(type) {
	case []any:
		for _, item := range existing {
			if key, ok := item.(string); ok && !seen[key] {
				required = append(required, key)
				seen[key] = true
			}
		}
	case []string:
		for _, key := range existing {
			if !seen[key] {
				required = append(required, key)
				seen[key] = true
			}
		}
	}
	for _, key := range []string{"poc", "cvss"} {
		if !seen[key] {
			required = append(required, key)
			seen[key] = true
		}
	}
	next["required"] = required
	return next
}

// HasFindingEvidenceSchema reports whether a decoded tool schema already asks
// for structured POC/CVSS. Helpful in tests and validation diagnostics.
func HasFindingEvidenceSchema(schema map[string]any) bool {
	raw, _ := json.Marshal(schema)
	return strings.Contains(string(raw), `"poc"`) && strings.Contains(string(raw), `"cvss"`)
}
