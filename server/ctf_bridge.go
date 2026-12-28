// ctf_bridge.go：CTF 场景 → Heimdall 引擎的桥接。
//
// 场景（task_category）设 asset_mode="ctf" → 用这个场景创建的任务，
// 不走 vermilion 的 planner/worker 引擎，而是交给 Heimdall 原版 CTF 求解器
//（Pi solver → Observer → Claude Agent SDK goal loop，全部原样不动）。
//
// 对应关系存 data/ctf-bridge.json：vermilion task id → {heimdall project, code}。
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"norma/llm"
)

const ctfBridgeProjectName = "vermilion-ctf"

type ctfBridgeLink struct {
	TaskID         string `json:"task_id"`
	Project        string `json:"project"`
	Code           string `json:"code"`
	URL            string `json:"url"`
	HeimdallTaskID string `json:"heimdall_task_id,omitempty"`
	CreatedAt      int64  `json:"created_at"`
}

var ctfBridgeMu sync.Mutex

func ctfBridgePath() string {
	wd, err := os.Getwd()
	if err != nil {
		return "ctf-bridge.json"
	}
	return filepath.Join(wd, "data", "ctf-bridge.json")
}

func ctfBridgeLoad() map[string]ctfBridgeLink {
	out := map[string]ctfBridgeLink{}
	b, err := os.ReadFile(ctfBridgePath())
	if err != nil {
		return out
	}
	_ = json.Unmarshal(b, &out)
	return out
}

func ctfBridgeSave(m map[string]ctfBridgeLink) {
	_ = os.MkdirAll(filepath.Dir(ctfBridgePath()), 0o755)
	b, _ := json.MarshalIndent(m, "", "  ")
	_ = os.WriteFile(ctfBridgePath(), b, 0o644)
}

var ctfURLRe = regexp.MustCompile(`https?://[^\s"'\x60<>()（）,，;；]+`)

// ctfFirstURL 取文本中第一个 http(s) URL（场景任务的描述/目标里粘的题目地址）。
func ctfFirstURL(text string) string {
	m := ctfURLRe.FindString(text)
	if m == "" {
		return ""
	}
	return strings.TrimRight(m, ".,;:!?）)]}")
}

func ctfBridgeGET(path string) (int, []byte, error) {
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Get(ctfUpstreamURL().String() + path)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return resp.StatusCode, b, nil
}

// ctfBridgeEnsureProject 找/建 Heimdall 里给 vermilion 用的专用项目。
func ctfBridgeEnsureProject() (string, error) {
	st, body, err := ctfBridgeGET("/api/projects")
	if err != nil {
		return "", err
	}
	if st >= 400 {
		return "", fmt.Errorf("heimdall /api/projects -> %d", st)
	}
	var list struct {
		Items []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"items"`
	}
	if json.Unmarshal(body, &list) == nil {
		for _, p := range list.Items {
			if p.Name == ctfBridgeProjectName {
				return p.ID, nil
			}
		}
	}
	code, resp, err := ctfUpstreamJSON(http.MethodPost, "/api/projects", map[string]any{
		"name": ctfBridgeProjectName,
		"note": "vermilion CTF 场景自动创建",
	})
	if err != nil {
		return "", err
	}
	if code >= 400 {
		return "", fmt.Errorf("heimdall 创建项目失败 %d: %s", code, strings.TrimSpace(string(resp)))
	}
	var created struct {
		Project struct {
			ID string `json:"id"`
		} `json:"project"`
	}
	if err := json.Unmarshal(resp, &created); err != nil || created.Project.ID == "" {
		return "", fmt.Errorf("heimdall 创建项目响应异常: %s", strings.TrimSpace(string(resp)))
	}
	return created.Project.ID, nil
}

// ctfBridgeLaunch 把一条 vermilion CTF 场景任务启动为 Heimdall 任务（异步调用）。
func (s *Server) ctfBridgeLaunch(t *Task, text string) {
	u := ctfFirstURL(text)
	if u == "" {
		log.Printf("[ctf] 任务 #%s 用 CTF 场景但没有在描述/目标里找到题目 URL，未启动 Heimdall", t.ID)
		return
	}
	project, err := ctfBridgeEnsureProject()
	if err != nil {
		log.Printf("[ctf] 任务 #%s 启动失败（Heimdall 项目）: %v", t.ID, err)
		return
	}
	name := strings.TrimSpace(t.Name)
	if name == "" {
		name = "CTF-" + t.ID
	}
	code, resp, err := ctfUpstreamJSON(http.MethodPost, "/api/projects/"+project+"/tasks", map[string]any{
		"name":      name,
		"kind":      "url",
		"url":       u,
		"code":      "",
		"workspace": "auto",
	})
	if err != nil {
		log.Printf("[ctf] 任务 #%s 在 Heimdall 建任务失败: %v", t.ID, err)
		return
	}
	if code >= 400 {
		log.Printf("[ctf] 任务 #%s 在 Heimdall 建任务失败 %d: %s", t.ID, code, strings.TrimSpace(string(resp)))
		return
	}
	var created struct {
		Task struct {
			ID   string `json:"id"`
			Code string `json:"code"`
		} `json:"task"`
	}
	if err := json.Unmarshal(resp, &created); err != nil || created.Task.Code == "" {
		log.Printf("[ctf] 任务 #%s Heimdall 建任务响应异常: %s", t.ID, strings.TrimSpace(string(resp)))
		return
	}

	// 立刻启动（用户不需要再点开始）
	rstatus, rresp, err := ctfUpstreamJSON(http.MethodPost, "/api/run", map[string]any{
		"code":       created.Task.Code,
		"url":        u,
		"close_after": false,
		"workspace":  "auto",
		"project_id": project,
	})
	if err != nil {
		log.Printf("[ctf] 任务 #%s Heimdall run 调用失败: %v", t.ID, err)
	} else if rstatus >= 400 {
		log.Printf("[ctf] 任务 #%s Heimdall run 失败 %d: %s", t.ID, rstatus, strings.TrimSpace(string(rresp)))
	}

	ctfBridgeMu.Lock()
	links := ctfBridgeLoad()
	links[t.ID] = ctfBridgeLink{
		TaskID:         t.ID,
		Project:        project,
		Code:           created.Task.Code,
		URL:            u,
		HeimdallTaskID: created.Task.ID,
		CreatedAt:      time.Now().Unix(),
	}
	ctfBridgeSave(links)
	ctfBridgeMu.Unlock()
	log.Printf("[ctf] 任务 #%s → Heimdall %s/%s 已启动（url=%s）", t.ID, project, created.Task.Code, u)
}

// ctfBridgeGetLink 返回任务对应的 Heimdall 链接。
func (s *Server) ctfBridgeGetLink(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ctfBridgeMu.Lock()
	link, ok := ctfBridgeLoad()[id]
	ctfBridgeMu.Unlock()
	if !ok {
		writeErr(w, http.StatusNotFound, "这个任务没有 Heimdall 记录（不是 CTF 场景创建或尚未启动）")
		return
	}
	go s.ctfBridgeSyncStatus(id)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "link": link})
}

// ctfBridgeControl 停止 / 重跑 Heimdall 任务。
func (s *Server) ctfBridgeControl(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	action := r.PathValue("action")
	ctfBridgeMu.Lock()
	link, ok := ctfBridgeLoad()[id]
	ctfBridgeMu.Unlock()
	if !ok {
		writeErr(w, http.StatusNotFound, "这个任务没有 Heimdall 记录")
		return
	}
	var path string
	payload := map[string]any{"code": link.Code, "project_id": link.Project}
	switch action {
	case "stop":
		path = "/api/stop"
	case "run":
		path = "/api/run"
		payload["url"] = link.URL
		payload["close_after"] = false
		payload["workspace"] = "auto"
	default:
		writeErr(w, http.StatusBadRequest, "action must be stop|run")
		return
	}
	st, resp, err := ctfUpstreamJSON(http.MethodPost, path, payload)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "CTF 引擎（Heimdall）不可用: "+err.Error())
		return
	}
	if st >= 400 {
		writeErr(w, st, strings.TrimSpace(string(resp)))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(resp)
}

// ctfAssetMode 判断场景是否 CTF（asset_mode == ctf）。
func ctfAssetMode(assetMode string) bool {
	return strings.EqualFold(strings.TrimSpace(assetMode), "ctf")
}

var _ = url.URL{}


// ctfVermilionStatus 把 CTF 引擎的 progress.status 映射成 vermilion 任务状态。
func ctfVermilionStatus(heimdallStatus string) string {
	switch strings.ToLower(strings.TrimSpace(heimdallStatus)) {
	case "running", "starting", "queued":
		return "running"
	case "done":
		return "done"
	case "timeout":
		return "timeout"
	case "failed":
		return "failed"
	case "stopped", "stopping":
		return "stopped"
	}
	return ""
}

// ctfBridgeSyncStatus 读取 CTF 引擎进度，把 vermilion 任务状态同步到真实状态。
// CTF 任务不跑 vermilion 引擎，所以它们的生命周期状态由这里驱动。
func (s *Server) ctfBridgeSyncStatus(taskID string) {
	ctfBridgeMu.Lock()
	link, ok := ctfBridgeLoad()[taskID]
	ctfBridgeMu.Unlock()
	if !ok {
		return
	}
	st, body, err := ctfBridgeGET("/api/progress/" + url.PathEscape(link.Code) + "?project=" + url.QueryEscape(link.Project))
	if err != nil || st >= 400 {
		return
	}
	var p struct {
		Status string `json:"status"`
	}
	if json.Unmarshal(body, &p) != nil {
		return
	}
	mapped := ctfVermilionStatus(p.Status)
	if mapped == "" {
		return
	}
	t, ok := s.m.Task(taskID)
	if !ok || t == nil {
		return
	}
	if t.lifecycleSnapshot().Status == mapped {
		return
	}
	if err := s.m.SetTaskStatus(taskID, mapped); err != nil {
		log.Printf("[ctf] task %s 状态同步失败: %v", taskID, err)
		return
	}
	log.Printf("[ctf] task %s 状态同步 → %s（CTF 引擎 %s）", taskID, mapped, p.Status)
}


type ctfDigestResponse struct {
	Digest    string `json:"digest"`
	CallID    string `json:"call_id"`
	CallCount int    `json:"call_count"`
	Status    string `json:"status"`
	UpdatedAt int64  `json:"updated_at"`
	Cached    bool   `json:"cached,omitempty"`
}

var (
	ctfDigestMu    sync.Mutex
	ctfDigestCache = map[string]ctfDigestResponse{}
)

const ctfDigestSystem = "你是 CTF 解题复盘助手。下面是自动解题 Agent 的思考/行动文字（可能是英文、很长、夹带工具输出）。请用中文、写给人类看，按时间顺序整理一份『解题思考记录』：主要尝试、关键发现、失败与纠正、当前结论和下一步。用 Markdown 列表，6-12 条要点，每条 1-2 句。不要编造；保留关键的 URL、参数、flag 原样。"

// ctfBridgeDigest 用 vermilion 当前 LLM 把 CTF 最新一段对话翻成中文思考记录（按 callId 缓存）。
func (s *Server) ctfBridgeDigest(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ctfBridgeMu.Lock()
	link, ok := ctfBridgeLoad()[id]
	ctfBridgeMu.Unlock()
	if !ok {
		writeErr(w, http.StatusNotFound, "这个任务没有 CTF 记录")
		return
	}
	status := ""
	if st, body, err := ctfBridgeGET("/api/progress/" + url.PathEscape(link.Code) + "?project=" + url.QueryEscape(link.Project)); err == nil && st < 400 {
		var p struct {
			Status string `json:"status"`
		}
		if json.Unmarshal(body, &p) == nil {
			status = p.Status
		}
	}
	st, body, err := ctfBridgeGET("/api/sessions/" + url.PathEscape(link.Code) + "?project=" + url.QueryEscape(link.Project))
	if err != nil || st >= 400 {
		writeErr(w, http.StatusServiceUnavailable, "无法读取 CTF 会话记录")
		return
	}
	var list struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	_ = json.Unmarshal(body, &list)
	if len(list.Items) == 0 {
		writeJSON(w, http.StatusOK, ctfDigestResponse{Status: status})
		return
	}
	latest := list.Items[0].ID
	key := id + "|" + latest
	ctfDigestMu.Lock()
	hit, cached := ctfDigestCache[key]
	ctfDigestMu.Unlock()
	if cached {
		hit.Status = status
		hit.CallCount = len(list.Items)
		hit.Cached = true
		writeJSON(w, http.StatusOK, hit)
		return
	}

	st2, body2, err := ctfBridgeGET("/api/sessions/" + url.PathEscape(link.Code) + "/" + url.PathEscape(latest) + "?project=" + url.QueryEscape(link.Project))
	if err != nil || st2 >= 400 {
		writeErr(w, http.StatusServiceUnavailable, "无法读取 CTF 会话详情")
		return
	}
	var detail struct {
		Messages []struct {
			Role  string `json:"role"`
			Parts []struct {
				Kind string `json:"kind"`
				Text string `json:"text"`
			} `json:"parts"`
		} `json:"messages"`
	}
	_ = json.Unmarshal(body2, &detail)
	const maxEach = 1200
	const maxTotal = 24000
	var sb strings.Builder
	for _, m := range detail.Messages {
		if m.Role != "assistant" {
			continue
		}
		for _, p := range m.Parts {
			if p.Kind != "text" {
				continue
			}
			t := strings.TrimSpace(p.Text)
			if t == "" {
				continue
			}
			if len(t) > maxEach {
				t = t[:maxEach] + "…"
			}
			sb.WriteString(t)
			sb.WriteString("\n---\n")
			if sb.Len() >= maxTotal {
				break
			}
		}
		if sb.Len() >= maxTotal {
			break
		}
	}
	text := sb.String()
	if len(text) > maxTotal {
		text = text[:maxTotal]
	}
	if strings.TrimSpace(text) == "" {
		writeJSON(w, http.StatusOK, ctfDigestResponse{CallID: latest, CallCount: len(list.Items), Status: status})
		return
	}

	cfg, okcfg := s.loadLLMConfig()
	if !okcfg {
		writeErr(w, http.StatusBadRequest, "vermilion 还没有可用的 LLM 配置，无法生成中文思考记录")
		return
	}
	prov, err := cfg.NewProvider()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	msg, _, _, err := prov.Complete(ctx, llm.CompletionRequest{
		System:   []string{ctfDigestSystem},
		Messages: []llm.Message{llm.UserText("下面是自动解题 Agent 的思考/行动记录：\n\n" + text)},
	})
	if err != nil {
		writeErr(w, http.StatusBadGateway, "生成中文思考记录失败: "+err.Error())
		return
	}
	resp := ctfDigestResponse{
		Digest:    strings.TrimSpace(msg.Text()),
		CallID:    latest,
		CallCount: len(list.Items),
		Status:    status,
		UpdatedAt: time.Now().Unix(),
	}
	ctfDigestMu.Lock()
	ctfDigestCache[key] = resp
	ctfDigestMu.Unlock()
	writeJSON(w, http.StatusOK, resp)
}
