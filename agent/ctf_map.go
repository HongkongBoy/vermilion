package agent

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
)

// CTF 场景专用（仅 category 名为 CTF 的任务）：从 graphOverviewData 里压出一张「短地图」，
// 供 planner 每轮在常规态势后看到：已确认 / 已验证发现 / 已试错 / 待挖方向 / 提示 / 冲突。
// 其他场景完全不调用这些函数，行为不变。

var ctfTaskIDs sync.Map

// MarkCTFTask 注册一个任务为 CTF 场景（server 在 createTask / 启动恢复时调用）。
func MarkCTFTask(taskID int64) { ctfTaskIDs.Store(taskID, struct{}{}) }

// IsCTFTask 该任务是否 CTF 场景。
func IsCTFTask(taskID int64) bool {
	_, ok := ctfTaskIDs.Load(taskID)
	return ok
}

// ctfPick 从 graphOverviewData 里取一个数组（[]map[string]any 或 JSON 可解的数组）。
func ctfPick(data map[string]any, key string) []map[string]any {
	raw, ok := data[key]
	if !ok || raw == nil {
		return nil
	}
	if arr, ok := raw.([]map[string]any); ok {
		return arr
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return nil
	}
	var out []map[string]any
	if json.Unmarshal(b, &out) != nil {
		return nil
	}
	return out
}

func ctfStr(v any) string {
	s, _ := v.(string)
	return strings.TrimSpace(s)
}

func ctfClip(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len([]rune(s)) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n]) + "…"
}

// ctfSummaryOf 从意图/事实节点里取一句摘要。
func ctfSummaryOf(it map[string]any) string {
	for _, k := range []string{"summary", "text", "name", "title", "label", "description"} {
		if s := ctfStr(it[k]); s != "" {
			return s
		}
	}
	return ""
}

func ctfLines(sb *strings.Builder, label string, items []map[string]any, max int, withState bool) {
	if len(items) == 0 {
		return
	}
	if len(items) > max {
		items = items[:max]
	}
	fmt.Fprintf(sb, "%s:\n", label)
	for _, it := range items {
		s := ctfSummaryOf(it)
		if s == "" {
			continue
		}
		if withState {
			if st := ctfStr(it["state"]); st != "" {
				s = "[" + st + "] " + s
			}
		}
		fmt.Fprintf(sb, "- %s\n", ctfClip(s, 220))
	}
}

// renderCTFMap 由当前图数据生成 CTF 短地图（只给 CTF 场景的 planner 用）。
func renderCTFMap(data map[string]any) string {
	if data == nil {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("\n\n【CTF 短地图（系统从探索图自动压出，仅 CTF 场景；与上面的完整态势互补，冲突时以图为准）】\n")

	// 目标状态
	if goals := ctfPick(data, "goals"); len(goals) > 0 {
		sb.WriteString("目标: ")
		n := 0
		for _, g := range goals {
			t := ctfStr(g["text"])
			if t == "" {
				continue
			}
			if n > 0 {
				sb.WriteString(" | ")
			}
			fmt.Fprintf(&sb, "[%s] %s", ctfStr(g["state"]), ctfClip(t, 120))
			n++
			if n >= 4 {
				break
			}
		}
		sb.WriteString("\n")
	}

	// ANGLES = 还能继续挖的方向（开放/在跑/已指派）
	ctfLines(&sb, "ANGLES（待挖 / 在跑方向）", ctfPick(data, "open_intents"), 10, false)
	ctfLines(&sb, "ANGLES（running）", ctfPick(data, "running_intents"), 6, false)
	ctfLines(&sb, "ANGLES（已指派待领）", ctfPick(data, "assigned_intents"), 6, false)

	// TRIED-MISS = 已经有结论的尝试（done/blocked/exhausted）——不要原样重试
	ctfLines(&sb, "TRIED-MISS（已尝试的结论；不要原样重试，只有新证据才换角度重开）", ctfPick(data, "recent_done_intents"), 10, true)

	// CONFIRMED = 已确认事实 / 已确认发现
	ctfLines(&sb, "CONFIRMED（已确认事实）", ctfPick(data, "recent_facts"), 10, false)
	ctfLines(&sb, "CONFIRMED FINDINGS（已确认发现）", ctfPick(data, "finding_list"), 8, false)

	// 人类/主 agent 的提示
	ctfLines(&sb, "HINTS（战略提示）", ctfPick(data, "hints"), 6, true)

	// TENSION：待审核/被驳回的意图（与已确认事实可能有冲突的那类）
	ctfLines(&sb, "TENSION（待审 / 被驳回待修订）", ctfPick(data, "proposed_intents"), 5, true)
	ctfLines(&sb, "TENSION（rejected）", ctfPick(data, "rejected_intents"), 5, true)

	sb.WriteString("用法：优先从 ANGLES 里挑未覆盖方向；把 TRIED-MISS 当已排除方向，除非有新证据；目标未达成且没有在跑/待挖方向时必须派新意图。\n")
	return sb.String()
}
