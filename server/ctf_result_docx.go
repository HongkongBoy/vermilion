package server

import (
	_ "embed"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
)

// ctf_result_docx.go：CTF 结果报告（Markdown）导出 Word。复用内嵌的 python-docx 脚本。

//go:embed ctf_result_docx_gen.py
var ctfResultDocxPy string

// getCtfResultDocx GET /api/ctf/flags/{id}/docx → Word 附件
func (s *Server) getCtfResultDocx(w http.ResponseWriter, r *http.Request) {
	t, ok := s.ctfTaskForFlag(w, r)
	if !ok {
		return
	}
	md := s.ctfResultMarkdown(t)
	tmpDir := filepath.Join(s.dataDir, "ctf-docx")
	if err := os.MkdirAll(tmpDir, 0o755); err != nil {
		writeErr(w, 500, "创建目录失败: "+err.Error())
		return
	}
	mdPath := filepath.Join(tmpDir, "ctf-result-"+t.ID+".md")
	docxPath := filepath.Join(tmpDir, "ctf-result-"+t.ID+".docx")
	pyPath := filepath.Join(tmpDir, "ctf_result_docx_gen.py")
	if err := os.WriteFile(mdPath, []byte(md), 0o644); err != nil {
		writeErr(w, 500, "写 Markdown 失败: "+err.Error())
		return
	}
	if err := os.WriteFile(pyPath, []byte(ctfResultDocxPy), 0o644); err != nil {
		writeErr(w, 500, "写生成脚本失败: "+err.Error())
		return
	}
	cmd := exec.Command(s.auditPython(), pyPath, mdPath, docxPath)
	cmd.Env = append(os.Environ(), "PYTHONIOENCODING=utf-8")
	if out, err := cmd.CombinedOutput(); err != nil {
		writeErr(w, 500, "Word 生成失败: "+err.Error()+" — "+string(out))
		return
	}
	w.Header().Set("Content-Disposition", "attachment; filename=\"ctf-result-"+t.ID+".docx\"")
	w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
	http.ServeFile(w, r, docxPath)
}
