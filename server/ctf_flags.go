package server

import (
	"encoding/json"
	"vermilion/db"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

// ctf_flags.go：CTF 场景专用的 flag 候选 / 已验证。
//
// - 候选：从任务的 activity 摘要、意图/事实/发现节点 payload 文本里用正则抓 flag 形态的串；
// - 已验证：只有经人工确认（POST .../verify）的才算 verified（没有平台校验器时不假装验过）。
// 存储：data/ctf-flags.json { "taskID": { "flag":"value" } }。
// 只有 CTF 场景（category_nkey == ctf）的任务可用这些接口；其他任务 404。

var ctfFlagRe = regexp.MustCompile(`[A-Za-z][A-Za-z0-9_-]{1,33}\{[^{}\r\n]{4,200}\}`)

var ctfFlagsMu sync.Mutex

func ctfFlagsPath() string {
	wd, err := os.Getwd()
	if err != nil {
		return "ctf-flags.json"
	}
	return filepath.Join(wd, "data", "ctf-flags.json")
}

func ctfFlagsLoad() map[string]map[string]bool {
	out := map[string]map[string]bool{}
	b, err := os.ReadFile(ctfFlagsPath())
	if err != nil {
		return out
	}
	_ = json.Unmarshal(b, &out)
	return out
}

func ctfFlagsSave(m map[string]map[string]bool) {
	_ = os.MkdirAll(filepath.Dir(ctfFlagsPath()), 0o755)
	b, _ := json.MarshalIndent(m, "", "  ")
	_ = os.WriteFile(ctfFlagsPath(), b, 0o644)
}

// ctfTaskForFlag 取任务并确认它是 CTF 场景（category_nkey == ctf）。
func (s *Server) ctfTaskForFlag(w http.ResponseWriter, r *http.Request) (*Task, bool) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok || t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return nil, false
	}
	if strings.ToLower(strings.TrimSpace(t.CategoryNKey)) != "ctf" {
		writeErr(w, http.StatusNotFound, "not a CTF task")
		return nil, false
	}
	return t, true
}

// ctfCollectCandidates 扫任务的 activity/节点文本抓 flag 候选。
func (s *Server) ctfCollectCandidates(t *Task) []string {
	seen := map[string]bool{}
	var out []string
	add := func(texts ...string) {
		for _, text := range texts {
			for _, m := range ctfFlagRe.FindAllString(text, -1) {
				m = strings.TrimSpace(m)
				if m != "" && !seen[m] {
					seen[m] = true
					out = append(out, m)
				}
			}
		}
	}
	if t.Store != nil {
		if items, _, err := t.Store.ActivityList(nil, 0, 3000); err == nil {
			for _, a := range items {
				add(a.Summary, a.Detail)
			}
		}
		for _, kind := range []string{"intent", "fact", "finding", "hint"} {
			if nodes, _ := t.Store.ListByKind(kind, 500); len(nodes) > 0 {
				for _, n := range nodes {
					add(string(n.Payload))
				}
			}
		}
	}
	return out
}

type ctfFlagView struct {
	Value       string `json:"value"`
	Verified    bool   `json:"verified"`
	FindingID   int64  `json:"finding_id,omitempty"`
	FindingName string `json:"finding_name,omitempty"`
	Severity    string `json:"severity,omitempty"`
	Writeup     string `json:"writeup,omitempty"`
}

// ctfFlagsGet GET /api/ctf/flags/{id} → {candidates:[{value,verified}], verified:[...] }
func (s *Server) ctfFlagsGet(w http.ResponseWriter, r *http.Request) {
	t, ok := s.ctfTaskForFlag(w, r)
	if !ok {
		return
	}
	views := map[string]*ctfFlagView{}
	get := func(v string) *ctfFlagView {
		if views[v] == nil {
			views[v] = &ctfFlagView{Value: v}
		}
		return views[v]
	}
	for _, c := range s.ctfCollectCandidates(t) {
		get(c)
	}
	// 结果页的核心来源：findings（名称/摘要/证据/报告）。
	if s.m != nil && s.m.pg != nil {
		if fs, _, err := s.m.pg.ListFindingsPage(db.FindingFilter{TaskID: t.ID}, 1, 200); err == nil {
			for _, f := range fs {
				if f == nil {
					continue
				}
				hay := strings.Join([]string{f.Name, f.Summary, f.Evidence}, "\n")
				for _, m := range ctfFlagRe.FindAllString(hay, -1) {
					v := get(strings.TrimSpace(m))
					if v.FindingID == 0 {
						v.FindingID = f.ID
						v.FindingName = f.Name
						v.Severity = f.Severity
						wp := strings.TrimSpace(f.Evidence)
						if full, gerr := s.m.pg.GetFinding(f.ID); gerr == nil && full != nil && strings.TrimSpace(full.Report) != "" {
							wp = strings.TrimSpace(full.Report)
						}
						if wp == "" {
							wp = strings.TrimSpace(f.Summary)
						}
						v.Writeup = wp
					}
				}
			}
		}
	}
	ctfFlagsMu.Lock()
	verified := ctfFlagsLoad()[t.ID]
	ctfFlagsMu.Unlock()
	for v := range verified {
		get(v)
	}
	out := make([]ctfFlagView, 0, len(views))
	for _, v := range views {
		v.Verified = verified[v.Value]
		out = append(out, *v)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "candidates": out})
}

// ctfFlagsVerify POST /api/ctf/flags/{id}/verify {value} → 人工确认该 flag 为已验证。
func (s *Server) ctfFlagsVerify(w http.ResponseWriter, r *http.Request) {
	t, ok := s.ctfTaskForFlag(w, r)
	if !ok {
		return
	}
	var req struct {
		Value string `json:"value"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json")
		return
	}
	v := strings.TrimSpace(req.Value)
	if v == "" {
		writeErr(w, http.StatusBadRequest, "value is required")
		return
	}
	ctfFlagsMu.Lock()
	all := ctfFlagsLoad()
	if all[t.ID] == nil {
		all[t.ID] = map[string]bool{}
	}
	all[t.ID][v] = true
	ctfFlagsSave(all)
	ctfFlagsMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "value": v, "verified": true})
}
