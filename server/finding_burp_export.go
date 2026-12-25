// finding_burp_export.go：独立「Burp 数据包导出」——把某个漏洞已绑定的流量证据，
// 按复现顺序（binding.position）打成 zip：index.md + 每条绑定一对
// NN-<role>-request.http / NN-<role>-response.http（原始 HTTP 文本，可直接贴进
// Burp Suite Repeater 重放）。不依赖交付报告/报告编辑，纯粹读已绑定的快照。
package server

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"vermilion/db"
	"vermilion/evidence"
)

func (s *Server) exportFindingBurp(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, false)
	if !ok {
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	tf, err := s.m.pg.GetFindingTraffic(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if tf == nil || len(tf.Bindings) == 0 {
		writeErr(w, 400, "该漏洞还没有关联流量，请先在「关联流量」里绑定流量证据")
		return
	}

	totalBindings := len(tf.Bindings)
	if raw := strings.TrimSpace(r.URL.Query().Get("bindings")); raw != "" {
		want := make(map[int64]bool)
		for _, part := range strings.Split(raw, ",") {
			if p := strings.TrimSpace(part); p != "" {
				if id, err := strconv.ParseInt(p, 10, 64); err == nil && id > 0 {
					want[id] = true
				}
			}
		}
		filtered := make([]db.FindingTrafficBinding, 0, len(want))
		for _, b := range tf.Bindings {
			if want[b.ID] {
				filtered = append(filtered, b)
			}
		}
		if len(filtered) == 0 {
			writeErr(w, 400, "选中的流量证据不存在或已被解绑")
			return
		}
		tf.Bindings = filtered
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	var idx strings.Builder
	fmt.Fprintf(&idx, "# Burp 复现包 — 漏洞 #%d\n\n", f.ID)
	if f.Name != "" {
		fmt.Fprintf(&idx, "- 漏洞名称: %s\n", f.Name)
	}
	if f.Severity != "" {
		fmt.Fprintf(&idx, "- 严重等级: %s\n", f.Severity)
	}
	if f.VulnClass != "" {
		fmt.Fprintf(&idx, "- 漏洞类型: %s\n", f.VulnClass)
	}
	if f.TaskName != "" || f.TaskID != nil {
		fmt.Fprintf(&idx, "- 所属任务: %s (#%d)\n", f.TaskName, derefInt64(f.TaskID))
	}
	fmt.Fprintf(&idx, "- 导出时间: %s\n", time.Now().Format("2006-01-02 15:04:05"))
	if len(tf.Bindings) != totalBindings {
		fmt.Fprintf(&idx, "- 流量证据: 仅选中的 %d 条（共绑定 %d 条）\n", len(tf.Bindings), totalBindings)
	}
	idx.WriteString("\n## 使用说明\n\n")
	idx.WriteString("1. 把 `NN-<role>-request.http` 的内容复制到 Burp Suite Repeater（或 Save request）重放；Host 头是捕获时的值。\n")
	idx.WriteString("2. 对应的 `NN-<role>-response.http` 是捕获时的响应快照（重放后的响应可能不同），用于对照证据。\n")
	idx.WriteString("3. 编号与漏洞详情页「关联流量」的复现顺序一致；role：proof=漏洞证明，verification=补充验证，baseline=正常对照，supporting=辅助证据。\n")
	idx.WriteString("4. 报文按 HTTP/1.1 文本表示（原 HTTP/2 请求行已改写为 HTTP/1.1；若需按 HTTP/2 复测请在 Burp Inspector 里切换协议）。\n")
	idx.WriteString("5. 本包只含已绑定的流量快照，不含其他流量；缺失正文/读取失败会在本节注明。\n")
	if strings.TrimSpace(f.Summary) != "" {
		idx.WriteString("\n## 漏洞摘要\n\n")
		idx.WriteString(strings.TrimSpace(f.Summary))
		idx.WriteString("\n")
	}
	idx.WriteString("\n## 复现顺序\n\n")

	store := s.evidenceStore()
	for i, b := range tf.Bindings {
		role := burpSafeName(b.Role)
		if role == "" {
			role = "supporting"
		}
		base := fmt.Sprintf("%02d-%s", i+1, role)
		snap := b.Snapshot

		reqBody, reqErr := readBurpBody(store, snap, "request")
		respBody, respErr := readBurpBody(store, snap, "response")

		writeZipEntry(zw, base+"-request.http", burpRequestPacket(snap, reqBody))
		writeZipEntry(zw, base+"-response.http", burpResponsePacket(snap, respBody))

		fmt.Fprintf(&idx, "%d. [%s] %s %s\n", i+1, role, snap.Method, snap.URL)
		if strings.TrimSpace(b.Note) != "" {
			fmt.Fprintf(&idx, "   - 说明: %s\n", strings.TrimSpace(b.Note))
		}
		fmt.Fprintf(&idx, "   - 请求包: `%s-request.http`\n", base)
		fmt.Fprintf(&idx, "   - 响应证据: `%s-response.http`\n", base)
		if reqErr != nil {
			fmt.Fprintf(&idx, "   - ⚠ 请求正文读取失败: %v\n", reqErr)
		}
		if respErr != nil {
			fmt.Fprintf(&idx, "   - ⚠ 响应正文读取失败: %v\n", respErr)
		}
		if snap.CapturedAt > 0 {
			fmt.Fprintf(&idx, "   - 捕获时间: %s\n", time.Unix(snap.CapturedAt, 0).Format("2006-01-02 15:04:05"))
		}
		idx.WriteString("\n")
	}

	writeZipEntry(zw, "index.md", []byte(idx.String()))
	if err := zw.Close(); err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="finding-%d-burp.zip"`, f.ID))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
	_, _ = w.Write(buf.Bytes())
}

func derefInt64(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}

func writeZipEntry(zw *zip.Writer, name string, data []byte) {
	fw, err := zw.Create(name)
	if err != nil {
		return
	}
	_, _ = fw.Write(data)
}

func readBurpBody(store *evidence.Store, snap db.TrafficEvidenceSnapshot, side string) ([]byte, error) {
	f, _, err := store.OpenBody(snap, side)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

// burpSafeName keeps only ASCII letters/digits for zip entry names.
func burpSafeName(s string) string {
	var b strings.Builder
	for _, c := range strings.ToLower(strings.TrimSpace(s)) {
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteRune(c)
		}
	}
	return b.String()
}

func hasHostHeader(head string) bool {
	lines := strings.Split(head, "\n")
	for _, ln := range lines[1:] {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(ln)), "host:") {
			return true
		}
	}
	return false
}

// burpRequestPacket turns a snapshot's request head + body into a Burp/Repeater-friendly
// raw HTTP/1.1 request (CRLF line endings, Host header present, HTTP/2 request line downgraded).
func burpRequestPacket(snap db.TrafficEvidenceSnapshot, body []byte) []byte {
	head := strings.ReplaceAll(snap.ReqHead, "\r\n", "\n")
	if strings.TrimSpace(head) == "" {
		head = snap.Method + " " + requestPath(snap.URL) + " HTTP/1.1"
	}
	if firstNL := strings.IndexByte(head, '\n'); firstNL >= 0 {
		first := strings.TrimRight(head[:firstNL], "\r")
		if strings.HasSuffix(strings.ToUpper(first), " HTTP/2.0") || strings.HasSuffix(strings.ToUpper(first), " HTTP/2") {
			first = strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(strings.TrimSpace(first), "2.0"), "2")) + "1.1"
			head = first + head[firstNL:]
		}
	} else if strings.HasSuffix(strings.ToUpper(strings.TrimSpace(head)), " HTTP/2.0") {
		head = strings.TrimSpace(head) + " HTTP/1.1"
	}
	head = strings.TrimRight(head, "\n")
	if !hasHostHeader(head) {
		if u, err := url.Parse(snap.URL); err == nil && u.Host != "" {
			head += "\nHost: " + u.Host
		}
	}
	if !strings.HasSuffix(head, "\n\n") {
		head += "\n\n"
	}
	out := []byte(strings.ReplaceAll(head, "\n", "\r\n"))
	out = append(out, body...)
	return out
}

func burpResponsePacket(snap db.TrafficEvidenceSnapshot, body []byte) []byte {
	head := strings.ReplaceAll(snap.RespHead, "\r\n", "\n")
	head = strings.TrimRight(head, "\n")
	if firstNL := strings.IndexByte(head, '\n'); firstNL >= 0 {
		first := strings.TrimSpace(head[:firstNL])
		if strings.HasPrefix(first, "HTTP ") {
			head = "HTTP/1.1 " + strings.TrimPrefix(first, "HTTP ") + head[firstNL:]
		}
	}
	if !strings.HasSuffix(head, "\n\n") {
		head += "\n\n"
	}
	out := []byte(strings.ReplaceAll(head, "\n", "\r\n"))
	out = append(out, body...)
	return out
}

func requestPath(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u == nil {
		return "/"
	}
	p := u.RequestURI()
	if p == "" {
		return "/"
	}
	return p
}
