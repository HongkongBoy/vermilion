// ctf_bridge.go：CTF 场景 → Heimdall 引擎的桥接。
//
// 场景（task_category）设 asset_mode="ctf" → 用这个场景创建的任务，
// 不走 vermilion 的 planner/worker 引擎，而是交给 Heimdall 原版 CTF 求解器
//（Pi solver → Observer → Claude Agent SDK goal loop，全部原样不动）。
//
// 对应关系存 data/ctf-bridge.json：vermilion task id → {heimdall project, code}。
package server

import (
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
