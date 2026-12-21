// report_docx.go：报告 Word(.docx) 下载——复用 report.Build 的结构化报告数据，
// 交给内嵌的 python-docx 脚本排版成正式 Word 文档。
package server

import (
	_ "embed"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"vermilion/db"
	"vermilion/report"
)

//go:embed report_docx_gen.py
var reportDocxGenPy string

// getReportDocx 生成并下载报告的 Word 版本。
func (s *Server) getReportDocx(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	findings, _ := t.Store.ListByKind(db.KindFinding, 1000)
	counts := map[string]int{}
	for _, ty := range []string{"root_domain", "ip", "subdomain", "app", "service", "endpoint"} {
		ns, _ := s.m.Assets().QueryByType(ty, 100000, 0)
		if len(ns) > 0 {
			counts[ty] = len(ns)
		}
	}

	data := report.Build(report.Input{
		Title: t.Description, Goal: t.Goal, GeneratedAt: time.Now(),
		AssetCounts: counts, Findings: findings, AssetMode: t.AssetMode,
	})
	jsonBytes, err := data.MarshalJSONBytes()
	if err != nil {
		writeErr(w, 500, "报告数据序列化失败: "+err.Error())
		return
	}

	tmpDir := filepath.Join(s.dataDir, "report-docx")
	if err := os.MkdirAll(tmpDir, 0o755); err != nil {
		writeErr(w, 500, "创建报告目录失败: "+err.Error())
		return
	}
	jsonPath := filepath.Join(tmpDir, "report-"+t.ID+".json")
	docxPath := filepath.Join(tmpDir, "report-"+t.ID+".docx")
	pyPath := filepath.Join(tmpDir, "report_docx_gen.py")
	if err := os.WriteFile(jsonPath, jsonBytes, 0o644); err != nil {
		writeErr(w, 500, "写报告数据失败: "+err.Error())
		return
	}
	if err := os.WriteFile(pyPath, []byte(reportDocxGenPy), 0o644); err != nil {
		writeErr(w, 500, "写生成脚本失败: "+err.Error())
		return
	}

	cmd := exec.Command(s.auditPython(), pyPath, jsonPath, docxPath)
	cmd.Env = append(os.Environ(), "PYTHONIOENCODING=utf-8")
	if out, err := cmd.CombinedOutput(); err != nil {
		writeErr(w, 500, "Word 生成失败: "+err.Error()+" — "+string(out))
		return
	}

	w.Header().Set("Content-Disposition", "attachment; filename=\""+filepath.Base(docxPath)+"\"")
	w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
	http.ServeFile(w, r, docxPath)
}