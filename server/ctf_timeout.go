package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"norma/llm"
	"vermilion/agent"
	"vermilion/db"
)

// ctf_timeout.go：CTF 场景专用「超时 → brief 摘要 → 续跑」。
//
// 只对 CTF 场景任务（agent.IsCTFTask）生效：任务到达任务级超时、终局 planner 判定未达成后，
// 把本轮做过的意图/事实压成 brief 写成 exploration hint（planner 每轮都会看到 hints，
// CTF 短地图也会显示 HINTS），然后 admitTask(resume) 把 timeout 任务复活并重置 deadline。
// 非 CTF 场景：Engine 不调用这个回调，行为完全不变。

const ctfTimeoutBriefSystem = "你是 CTF 解题过程的复盘者。下面是一道 CTF 题自动解题到超时时刻的状态（目标、已尝试的意图与状态、已确认事实）。请用中文写一份不超过 400 字的『前序摘要（brief）』，用 Markdown 列表：\n1. 已确认的发现\n2. 已试过 / 失败或已排除的方向\n3. 仍未解决的问题\n4. 下一轮优先尝试的 2-3 个具体方向（可执行的参数/路径/思路）\n只依据给出的信息，不要编造。"

func ctfClipRunes(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

func ctfNodeSummary(node *db.Node) string {
	if node == nil {
		return ""
	}
	var p map[string]any
	_ = json.Unmarshal(node.Payload, &p)
	for _, k := range []string{"summary", "text", "name", "title", "description"} {
		if v, ok := p[k].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// ctfTimeoutBrief 收集任务当前的意图/事实，让 LLM 生成中文 brief。
func (s *Server) ctfTimeoutBrief(t *Task) string {
	if t == nil || t.Store == nil {
		return ""
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "题目/目标：%s\n", strings.TrimSpace(t.Goal))
	if strings.TrimSpace(t.Description) != "" {
		fmt.Fprintf(&sb, "题目描述：%s\n", strings.TrimSpace(t.Description))
	}
	collect := func(kind, title string, max int) {
		nodes, _ := t.Store.ListByKind(kind, 200)
		if len(nodes) == 0 {
			return
		}
		fmt.Fprintf(&sb, "\n%s：\n", title)
		n := 0
		for _, node := range nodes {
			summary := ctfNodeSummary(node)
			if summary == "" {
				continue
			}
			fmt.Fprintf(&sb, "- [%s] %s\n", node.State, ctfClipRunes(summary, 300))
			n++
			if n >= max {
				break
			}
		}
	}
	collect(db.KindIntent, "已尝试的意图（state | 摘要）", 60)
	collect(db.KindFact, "探索事实（state | 摘要）", 40)
	collect(db.KindFinding, "已记录发现（state | 摘要）", 20)
	collect(db.KindGoal, "目标", 10)
	text := sb.String()
	if len(text) > 18000 {
		text = text[:18000]
	}

	cfg, ok := s.loadLLMConfig()
	if !ok {
		return ""
	}
	prov, err := cfg.NewProvider()
	if err != nil {
		log.Printf("[ctf] task %s brief: NewProvider: %v", t.ID, err)
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	msg, _, _, err := prov.Complete(ctx, llm.CompletionRequest{
		System:   []string{ctfTimeoutBriefSystem},
		Messages: []llm.Message{llm.UserText(text)},
	})
	if err != nil {
		log.Printf("[ctf] task %s brief 生成失败: %v", t.ID, err)
		return ""
	}
	return strings.TrimSpace(msg.Text())
}

// ctfBriefContinue 是 Engine 超时收尾的回调入口：只对 CTF 任务生效。
func (s *Server) ctfBriefContinue(t *Task) bool {
	if t == nil || t.Store == nil {
		return false
	}
	taskID, err := parseInt64TaskID(t.ID)
	if err != nil || !agent.IsCTFTask(taskID) {
		return false
	}
	brief := s.ctfTimeoutBrief(t)
	if strings.TrimSpace(brief) == "" {
		return false
	}
	if _, err := t.Store.AddNode(db.KindHint,
		map[string]any{"text": "【上一轮超时摘要 brief】\n" + brief},
		0, "active", "ctf", nil); err != nil {
		log.Printf("[ctf] task %s 写超时 brief 失败: %v", t.ID, err)
		return false
	}
	if _, err := s.admitTask(t, "resume"); err != nil {
		log.Printf("[ctf] task %s 超时后续跑失败: %v", t.ID, err)
		return false
	}
	log.Printf("[ctf] task %s 超时 → 已写 brief（hint）→ 续跑", t.ID)
	return true
}

func parseInt64TaskID(id string) (int64, error) {
	var n int64
	_, err := fmt.Sscanf(strings.TrimSpace(id), "%d", &n)
	return n, err
}
