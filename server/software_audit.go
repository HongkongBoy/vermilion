package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	actool "norma/tool"
	"vermilion/agent"
	"vermilion/db"
)

// software_audit.go：软件安全审计（MobSF 集成）服务与 Agent 工具。
// 流程：Agent 调 scan_binary（上传样本 + 静态扫描 + 评分）→ 后端把摘要存表、全量报告落
// dataDir/software-audit/ → Agent 用 get_binary_report 拿报告研判 → 只把确认的高中危
// 用 report_finding 报出，低危/信息归到报告附件。

// softwareAuditFileType 推断样本类型（仅 MobSF 静态分析支持的扩展名）。
func softwareAuditFileType(filePath string) string {
	switch strings.ToLower(filepath.Ext(filePath)) {
	case ".apk":
		return "apk"
	case ".ipa":
		return "ipa"
	case ".appx":
		return "appx"
	case ".msix":
		return "msix"
	case ".aab":
		return "aab"
	case ".jar", ".aar":
		return "jar"
	default:
		return ""
	}
}

// softwareAuditReportDir 返回全量报告落盘目录。
func (s *Server) softwareAuditReportDir() string {
	dir := filepath.Join(s.dataDir, "software-audit")
	_ = os.MkdirAll(dir, 0o755)
	return dir
}

// scanBinary 执行一次 MobSF 静态扫描，返回摘要。reportPath 为全量报告落盘路径。
func (s *Server) scanBinary(ctx context.Context, taskID int64, filePath, fileType string) (run db.SoftwareAuditRun, err error) {
	c := mobsfFromSettings(s.m.pg)
	if c == nil {
		return run, fmt.Errorf("MobSF 未配置或未启用，请先在系统配置里设置 MobSF 地址与 API Key")
	}
	if fileType == "" {
		fileType = softwareAuditFileType(filePath)
	}
	if fileType == "" {
		return run, fmt.Errorf("不支持的样本类型（支持 apk/ipa/appx/msix/aab/jar）")
	}
	if _, err := os.Stat(filePath); err != nil {
		return run, fmt.Errorf("样本文件不可读: %w", err)
	}

	// 本地 sha256（去重与审计留痕）。
	fileHash, err := sha256File(filePath)
	if err != nil {
		return run, err
	}

	run = db.SoftwareAuditRun{TaskID: taskID, FileName: filepath.Base(filePath), FileType: fileType, FileHash: fileHash, Status: "uploading"}
	run.ID, err = s.m.pg.CreateSoftwareAuditRun(ctx, run)
	if err != nil {
		return run, err
	}

	upload, err := c.Upload(ctx, filePath)
	if err != nil {
		_ = s.m.pg.FailSoftwareAuditRun(ctx, run.ID, err.Error())
		return run, err
	}

	// MobSF 4.x：upload 只上传，扫描需单独触发。
	if err := c.Scan(ctx, upload.Hash); err != nil {
		_ = s.m.pg.FailSoftwareAuditRun(ctx, run.ID, err.Error())
		return run, err
	}

	score, _, err := c.Scorecard(ctx, upload.Hash)
	if err != nil {
		_ = s.m.pg.FailSoftwareAuditRun(ctx, run.ID, err.Error())
		return run, err
	}

	report, err := c.ReportJSON(ctx, upload.Hash)
	if err != nil {
		_ = s.m.pg.FailSoftwareAuditRun(ctx, run.ID, err.Error())
		return run, err
	}

	// 摘要：评分卡关键字段 + 高中危告警计数。
	summary := mobsfSummary(score, report)
	// 全量报告落盘。文件名含 taskID 前缀，便于任务删除/归档时按前缀清理。
	reportPath := filepath.Join(s.softwareAuditReportDir(), fmt.Sprintf("task%d_%d_%s.json", taskID, run.ID, upload.Hash))
	if err := os.WriteFile(reportPath, report, 0o600); err != nil {
		_ = s.m.pg.FailSoftwareAuditRun(ctx, run.ID, fmt.Sprintf("写报告文件失败: %v", err))
		return run, err
	}

	run.MobsfHash = upload.Hash
	run.Status = "done"
	run.SecurityScore = score.SecurityScore
	run.CVSS = score.CVSS
	run.ReportPath = reportPath
	run.Summary = summary
	if err := s.m.pg.CompleteSoftwareAuditRun(ctx, run); err != nil {
		return run, err
	}
	// 报告已落盘 + 摘要已入库，清理 MobSF 容器侧的样本与反编译产物，防容器膨胀。
	// 清理失败不影响审计结果（只是容器多留一份数据），仅记日志。
	if err := c.DeleteScan(ctx, upload.Hash); err != nil {
		log.Printf("[software-audit] 清理 MobSF 扫描 %s 失败: %v", upload.Hash, err)
	}
	return run, nil
}

// mobsfSummary 从评分卡 + 报告里提炼出摘要（存表用），并统计高中危告警数。
func mobsfSummary(score mobsfScorecard, report json.RawMessage) json.RawMessage {
	summary := map[string]any{
		"app_name":       score.AppName,
		"package_name":   score.PackageName,
		"binary_name":    score.BinaryName,
		"version_name":   score.VersionName,
		"security_score": score.SecurityScore,
		"cvss":           score.CVSS,
	}
	if s := score.SecurityScore; s != nil {
		summary["security_score"] = *s
	}
	if v := score.CVSS; v != nil {
		summary["cvss"] = *v
	}
	// 高/中/低/信息级告警计数（MobSF report_json 的 code_analysis/findings 等字段，不同版本结构略异）。
	hi, med, low, info := countMobsfFindings(report)
	summary["high_count"] = hi
	summary["medium_count"] = med
	summary["low_count"] = low
	summary["info_count"] = info
	raw, _ := json.Marshal(summary)
	return raw
}

// countMobsfFindings 从 MobSF 报告里统计高/中/低/信息级发现数。
// MobSF 4.x 的 finding 结构是 map[findingID]{metadata:{cvss}, files:{...}}，没有 severity
// 字段，等级由 metadata.cvss 分数映射（业界通用 CVSS 分档）。
func countMobsfFindings(report json.RawMessage) (high, medium, low, info int) {
	var tree map[string]json.RawMessage
	if json.Unmarshal(report, &tree) != nil {
		return 0, 0, 0, 0
	}
	for _, key := range []string{"code_analysis", "binary_analysis", "network_security"} {
		section, ok := tree[key]
		if !ok {
			continue
		}
		var obj map[string]json.RawMessage
		if json.Unmarshal(section, &obj) != nil {
			continue
		}
		findingsRaw, ok := obj["findings"]
		if !ok {
			continue
		}
		var findings map[string]json.RawMessage
		if json.Unmarshal(findingsRaw, &findings) != nil {
			continue
		}
		for _, fraw := range findings {
			var f struct {
				Metadata struct {
					CVSS float64 `json:"cvss"`
				} `json:"metadata"`
			}
			if json.Unmarshal(fraw, &f) != nil {
				continue
			}
			switch cvssBucket(f.Metadata.CVSS) {
			case "high":
				high++
			case "medium":
				medium++
			case "low":
				low++
			case "info":
				info++
			}
		}
	}
	return high, medium, low, info
}

// cvssBucket 把 CVSS 分数映射到 high/medium/low/info 四档（业界通用分档）。
func cvssBucket(cvss float64) string {
	switch {
	case cvss >= 7.0:
		return "high"
	case cvss >= 4.0:
		return "medium"
	case cvss > 0:
		return "low"
	default:
		return "info"
	}
}

// softwareAuditTools 返回软件安全审计的 Agent 工具（scan_binary / get_binary_report）。
func (s *Server) softwareAuditTools() []actool.CoreTool {
	return []actool.CoreTool{s.scanBinaryTool(), s.getBinaryReportTool(), s.auditPETool()}
}

// auditPETool 用 pe_audit.py（pefile）对 Windows PE（exe/dll）做静态安全审计。
func (s *Server) auditPETool() actool.CoreTool {
	return roTool(
		"audit_pe",
		"对 Windows 可执行程序（exe/dll）做静态安全审计：PE 安全特性(ASLR/DEP/CFG)、数字签名、危险导入表(进程注入/提权/自启/键盘记录/反调试/远控)、节区熵(加壳线索)、可疑字符串(URL/IP/密钥)。返回 JSON 供研判，确认的高中危用 report_finding 报出。",
		objSchema(map[string]any{
			"file_path": strParam("PE 文件绝对路径（exe/dll）"),
		}, "file_path"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				FilePath string `json:"file_path"`
			}
			if err := json.Unmarshal(in, &req); err != nil || strings.TrimSpace(req.FilePath) == "" {
				return actool.Errorf("file_path 为必填"), nil
			}
			script := filepath.Join(s.skillDir, "software-security-audit", "scripts", "pe_audit.py")
			if _, err := os.Stat(script); err != nil {
				return actool.Errorf(fmt.Sprintf("PE 审计脚本缺失（%s），请确认 software-security-audit skill 的 scripts/pe_audit.py 存在", script)), nil
			}
			cmd := exec.CommandContext(ctx, "python", script, strings.TrimSpace(req.FilePath))
			var out bytes.Buffer
			cmd.Stdout = &out
			cmd.Stderr = &out
			if err := cmd.Run(); err != nil {
				return actool.Errorf(fmt.Sprintf("PE 审计失败: %v（输出: %s）", err, truncatePEOutput(out.String()))), nil
			}
			var result any
			if err := json.Unmarshal(out.Bytes(), &result); err != nil {
				return actool.Errorf(fmt.Sprintf("PE 审计输出解析失败: %v（输出: %s）", err, truncatePEOutput(out.String()))), nil
			}
			return jsonResult(result)
		},
	)
}

func truncatePEOutput(s string) string {
	if len(s) > 500 {
		return s[:500] + "…"
	}
	return s
}

func (s *Server) scanBinaryTool() actool.CoreTool {
	return wrTool(
		"scan_binary",
		"对安卓/移动应用样本（apk/ipa/appx/msix/aab）做静态安全审计：上传到 MobSF 扫描并返回安全评分与高中危告警计数。返回 run_id 供 get_binary_report 下钻完整报告。研判后只把确认的高中危用 report_finding 报出，低危/信息归报告。",
		objSchema(map[string]any{
			"file_path": strParam("样本绝对路径（建任务上传的文件会把绝对路径追加进描述）"),
			"file_type": strParam("可选：apk/ipa/appx/msix/aab/jar；缺省按扩展名推断"),
		}, "file_path"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			run := agent.RunInfoFrom(ctx)
			if run.TaskID <= 0 {
				return actool.Errorf("仅任务 Worker 可调用软件安全审计"), nil
			}
			var req struct {
				FilePath string `json:"file_path"`
				FileType string `json:"file_type"`
			}
			if err := json.Unmarshal(in, &req); err != nil || strings.TrimSpace(req.FilePath) == "" {
				return actool.Errorf("file_path 为必填"), nil
			}
			result, err := s.scanBinary(ctx, run.TaskID, strings.TrimSpace(req.FilePath), strings.TrimSpace(req.FileType))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := map[string]any{
				"run_id":          result.ID,
				"file_name":       result.FileName,
				"file_type":       result.FileType,
				"file_hash":       result.FileHash,
				"status":          result.Status,
				"security_score":  result.SecurityScore,
				"cvss":            result.CVSS,
				"summary":         result.Summary,
				"report_path":     result.ReportPath,
				"next":            "用 get_binary_report(run_id) 拿完整报告逐条研判",
			}
			return jsonResult(out)
		},
	)
}

func (s *Server) getBinaryReportTool() actool.CoreTool {
	return roTool(
		"get_binary_report",
		"读取某次软件安全审计（scan_binary）的完整静态扫描报告，供逐条研判告警：确认的高中危用 report_finding 报出，低危/信息归报告附件，误报忽略。",
		objSchema(map[string]any{
			"run_id": strParam("scan_binary 返回的 run_id"),
		}, "run_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				RunID int64 `json:"run_id"`
			}
			if err := json.Unmarshal(in, &req); err != nil || req.RunID <= 0 {
				return actool.Errorf("run_id 为必填"), nil
			}
			run := agent.RunInfoFrom(ctx)
			record, err := s.m.pg.GetSoftwareAuditRun(ctx, run.TaskID, req.RunID)
			if err != nil || record == nil {
				return actool.Errorf("审计记录不存在或不属于当前任务"), nil
			}
			// 全量报告落盘，这里读回摘要 + 报告路径（报告可能很大，Agent 按需读文件）。
			out := map[string]any{
				"run_id":         record.ID,
				"file_name":      record.FileName,
				"file_type":      record.FileType,
				"security_score": record.SecurityScore,
				"cvss":           record.CVSS,
				"summary":        record.Summary,
				"report_path":    record.ReportPath,
				"hint":           "全量报告已落盘到 report_path，用 Read 工具读取后逐条研判",
			}
			return jsonResult(out)
		},
	)
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// listSoftwareAuditRuns 返回某任务的软件审计批次列表（前端审计面板用）。
func (s *Server) listSoftwareAuditRuns(w http.ResponseWriter, r *http.Request) {
	taskID, err := parseTaskID(r.PathValue("id"))
	if err != nil {
		writeErr(w, 400, "任务标识无效")
		return
	}
	runs, err := s.m.pg.ListSoftwareAuditRuns(r.Context(), taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if runs == nil {
		runs = []db.SoftwareAuditRun{}
	}
	writeJSON(w, 200, map[string]any{"runs": runs})
}
