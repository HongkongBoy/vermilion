<<<<<<< ours
// side_questions.go：把「人类侧问」捕获机制挂到 agent 运行选项上，供 agent 反问人类并等待答复。
// 主要函数/类型：
//   - attachSideCapture：按 RunInfo 构造 sidequestion.Parent 并把捕获依赖注入 agentcore.Options。

package agent

import (
	"context"
	"strconv"
	"strings"

	"vermilion/sidequestion"
	"norma/agentcore"
)

func attachSideCapture(ctx context.Context, opts *agentcore.Options) context.Context {
	ri := RunInfoFrom(ctx)
	p := sidequestion.Parent{TaskID: ri.TaskID, ExplorationID: ri.ExplorationID, IntentID: ri.IntentID}
	if strings.HasPrefix(ri.SessionID, "conv-") {
		p.ConversationID, _ = strconv.ParseInt(strings.TrimPrefix(ri.SessionID, "conv-"), 10, 64)
	}
	if p.ConversationID > 0 {
		// 会话型与任务型二选一（side_question_sessions CHECK）：触发运行同时带
		// taskID（P-CLEAN 168e6d1 注入）与 conv- 会话 id，两列同非空会 23514。
		// 会话型优先，与 server 端 sideParent(kind=conversation) 语义一致。
		p.TaskID, p.ExplorationID, p.IntentID = 0, 0, 0
	}
	if p.ConversationID == 0 && (p.TaskID == 0 || p.ExplorationID == 0) {
		return ctx
	}
	ctx, opts.Deps = sidequestion.Attach(ctx, p, opts.Deps, opts.Provider)
	return ctx
}
=======
package agent

import (
	"context"
	"strconv"
	"strings"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/wpsec/ARTEX-local/sidequestion"
)

func sideCaptureParent(ri RunInfo) (sidequestion.Parent, bool) {
	// 任务触发的对话仍按任务计量和鉴权，但旁路快照只能归属对话。
	if raw, ok := strings.CutPrefix(ri.SessionID, "conv-"); ok {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 || strconv.FormatInt(id, 10) != raw {
			return sidequestion.Parent{}, false
		}
		return sidequestion.Parent{ConversationID: id}, true
	}
	if ri.TaskID <= 0 || ri.ExplorationID <= 0 || ri.IntentID < 0 {
		return sidequestion.Parent{}, false
	}
	return sidequestion.Parent{TaskID: ri.TaskID, ExplorationID: ri.ExplorationID, IntentID: ri.IntentID}, true
}

func attachSideCapture(ctx context.Context, opts *agentcore.Options) context.Context {
	p, ok := sideCaptureParent(RunInfoFrom(ctx))
	if !ok {
		return ctx
	}
	ctx, opts.Deps = sidequestion.Attach(ctx, p, opts.Deps, opts.Provider)
	return ctx
}
>>>>>>> theirs
