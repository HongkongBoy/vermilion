package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	actool "norma/tool"
)

// code_audit_pipeline.go：web-code-audit skill 的脚本工具封装。
// 把 Claude skill 里的 11 个 Python 脚本包成 vermilion 后端工具，让 Worker 直接调用，
// 覆盖「URI 全量映射 / 全局配置扫描 / 质量 Gate / 报告生成」这些确定性环节；
// 逐 URI 深度审计仍由 Worker 用 references 方法论执行（智能环节）。

// auditSkillScripts 返回 skill 脚本目录。
func (s *Server) auditSkillScripts() string {
	return filepath.Join(s.skillDir, "web-code-audit", "scripts")
}

// auditPython 返回配置的 python 解释器（缺省用 PATH 里的 python）。
func (s *Server) auditPython() string {
	if v, ok, _ := s.m.pg.GetSetting(settingPythonInterp); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return "python"
}

// runAuditScript 用配置的 python 解释器跑一个 skill 脚本，返回 stdout。
func (s *Server) runAuditScript(ctx context.Context, script string, args ...string) (string, error) {
	scriptPath := filepath.Join(s.auditSkillScripts(), script)
	if _, err := os.Stat(scriptPath); err != nil {
		return "", fmt.Errorf("脚本缺失（%s），请确认 web-code-audit skill 的 scripts 目录完整", scriptPath)
	}
	cmd := exec.CommandContext(ctx, s.auditPython(), append([]string{scriptPath}, args...)...)
	// skill 脚本输出含 emoji/中文，Windows 下强制 UTF-8，否则 GBK 控制台 print 崩溃（UnicodeEncodeError）。
	cmd.Env = append(os.Environ(), "PYTHONIOENCODING=utf-8")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("%v（输出: %s）", err, truncatePEOutput(out.String()))
	}
	return out.String(), nil
}

// codeAuditPipelineTools 返回 web-code-audit 流水线的后端工具。
func (s *Server) codeAuditPipelineTools() []actool.CoreTool {
	return []actool.CoreTool{
		s.scanURITool(),
		s.auditConfigTool(),
		s.validateAuditTool(),
		s.generateAuditReportTool(),
	}
}

// scanURITool 包装 scan_uri.py + generate_audit_checklist.py + validate_uri_list.py。
func (s *Server) scanURITool() actool.CoreTool {
	return wrTool(
		"scan_uri",
		"代码审计 Step1：扫描项目全部 HTTP 端点（URI），生成审计清单。产出 uri_checklist.json + audit_checklist.md，是「不遗漏任何端点」的基础。返回 URI 数量与清单路径。",
		objSchema(map[string]any{
			"project_path": strParam("项目源码根目录绝对路径"),
			"audit_dir":    strParam("审计输出目录绝对路径（全部中间状态放这里）"),
		}, "project_path", "audit_dir"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				ProjectPath string `json:"project_path"`
				AuditDir    string `json:"audit_dir"`
			}
			if err := json.Unmarshal(in, &req); err != nil || strings.TrimSpace(req.ProjectPath) == "" || strings.TrimSpace(req.AuditDir) == "" {
				return actool.Errorf("project_path 和 audit_dir 为必填"), nil
			}
			projectPath := strings.TrimSpace(req.ProjectPath)
			auditDir := strings.TrimSpace(req.AuditDir)
			if err := os.MkdirAll(auditDir, 0o755); err != nil {
				return actool.Errorf(fmt.Sprintf("创建审计目录失败: %v", err)), nil
			}
			uriList := filepath.Join(auditDir, "uri_checklist.json")
			out1, err := s.runAuditScript(ctx, "scan_uri.py", "--project", projectPath, "--output", uriList)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("URI 扫描失败: %v", err)), nil
			}
			_, err = s.runAuditScript(ctx, "generate_audit_checklist.py", "--audit-dir", auditDir, "--project-name", filepath.Base(projectPath))
			if err != nil {
				return actool.Errorf(fmt.Sprintf("生成清单失败: %v", err)), nil
			}
			_ = out1
			// 统计 URI 数量（uri_checklist.json 的结构以脚本为准，这里尽力提取）
			uriCount := countURIChecklist(uriList)
			return jsonResult(map[string]any{
				"audit_dir":    auditDir,
				"uri_count":    uriCount,
				"checklist":    filepath.Join(auditDir, "audit_checklist.md"),
				"next":         "审查清单后进入 Step2 全局配置扫描（audit_config）",
			})
		},
	)
}

// auditConfigTool 包装 audit_config.py（全局配置安全扫描）。
func (s *Server) auditConfigTool() actool.CoreTool {
	return wrTool(
		"audit_config",
		"代码审计 Step2：全局配置安全扫描（框架级共性问题：认证白名单、MyBatis ${} 注入、硬编码凭据、敏感配置）。产出 global_security_findings.md，逐 URI 审计时必须引用。",
		objSchema(map[string]any{
			"project_path": strParam("项目源码根目录绝对路径"),
			"audit_dir":    strParam("审计输出目录绝对路径"),
		}, "project_path", "audit_dir"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				ProjectPath string `json:"project_path"`
				AuditDir    string `json:"audit_dir"`
			}
			if err := json.Unmarshal(in, &req); err != nil || strings.TrimSpace(req.ProjectPath) == "" || strings.TrimSpace(req.AuditDir) == "" {
				return actool.Errorf("project_path 和 audit_dir 为必填"), nil
			}
			out, err := s.runAuditScript(ctx, "audit_config.py", "--project", strings.TrimSpace(req.ProjectPath), "--audit-dir", strings.TrimSpace(req.AuditDir))
			if err != nil {
				return actool.Errorf(fmt.Sprintf("全局配置扫描失败: %v", err)), nil
			}
			return jsonResult(map[string]any{
				"audit_dir": req.AuditDir,
				"findings":  filepath.Join(strings.TrimSpace(req.AuditDir), "global_security_findings.md"),
				"tail":      truncatePEOutput(out),
				"next":      "进入 Step3 逐 URI 深度审计（用 references/SUBTASK_PROMPT_TEMPLATE.md 方法论）",
			})
		},
	)
}

// validateAuditTool 包装 validate_audit_quality.py（质量 Gate）。
func (s *Server) validateAuditTool() actool.CoreTool {
	return roTool(
		"validate_audit",
		"代码审计 Step3.5：质量 Gate，校验每条 URI 审计文件的完整性（调用链≥3层、参数全量、修复建议、severity、PoC）。不合格的 URI 会打回重审。",
		objSchema(map[string]any{
			"audit_dir": strParam("审计输出目录绝对路径"),
		}, "audit_dir"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				AuditDir string `json:"audit_dir"`
			}
			if err := json.Unmarshal(in, &req); err != nil || strings.TrimSpace(req.AuditDir) == "" {
				return actool.Errorf("audit_dir 为必填"), nil
			}
			out, err := s.runAuditScript(ctx, "validate_audit_quality.py", "--audit-dir", strings.TrimSpace(req.AuditDir))
			if err != nil {
				return actool.Errorf(fmt.Sprintf("质量校验失败: %v", err)), nil
			}
			return jsonResult(map[string]any{
				"audit_dir": req.AuditDir,
				"output":    truncatePEOutput(out),
			})
		},
	)
}

// generateAuditReportTool 包装 step4_report.py（Word+Excel 报告）。
func (s *Server) generateAuditReportTool() actool.CoreTool {
	return wrTool(
		"generate_audit_report",
		"代码审计 Step4：生成正式审计报告（Word 报告 + Excel 漏洞清单）。依赖 python-docx / openpyxl，缺失需先 pip install。",
		objSchema(map[string]any{
			"audit_dir":    strParam("审计输出目录绝对路径"),
			"project_path": strParam("项目源码根目录绝对路径（用于路径解析）"),
		}, "audit_dir", "project_path"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				AuditDir    string `json:"audit_dir"`
				ProjectPath string `json:"project_path"`
			}
			if err := json.Unmarshal(in, &req); err != nil || strings.TrimSpace(req.AuditDir) == "" || strings.TrimSpace(req.ProjectPath) == "" {
				return actool.Errorf("audit_dir 和 project_path 为必填"), nil
			}
			out, err := s.runAuditScript(ctx, "step4_report.py", "--audit-dir", strings.TrimSpace(req.AuditDir), "--project", strings.TrimSpace(req.ProjectPath))
			if err != nil {
				return actool.Errorf(fmt.Sprintf("报告生成失败: %v", err)), nil
			}
			return jsonResult(map[string]any{
				"audit_dir": req.AuditDir,
				"output":    truncatePEOutput(out),
				"next":      "报告（docx/xlsx）已生成到 audit_dir 下，交付给用户",
			})
		},
	)
}

// countURIChecklist 尽力统计 uri_checklist.json 里的 URI 数量。
func countURIChecklist(path string) int {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	var tree any
	if json.Unmarshal(raw, &tree) != nil {
		return 0
	}
	return countJSONLeaf(tree)
}

func countJSONLeaf(v any) int {
	switch t := v.(type) {
	case []any:
		n := 0
		for _, e := range t {
			n += countJSONLeaf(e)
		}
		return n
	case map[string]any:
		// uri_checklist 常见结构：map[模块][]uri 或 []uri。这里对 map 里的数组计数。
		if uris, ok := t["uris"].([]any); ok {
			return len(uris)
		}
		if uris, ok := t["uri"].([]any); ok {
			return len(uris)
		}
		n := 0
		for _, e := range t {
			n += countJSONLeaf(e)
		}
		return n
	default:
		return 0
	}
}