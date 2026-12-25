package agent

import (
	"context"
	"strconv"
	"strings"

	"norma/agentcore"
	"vermilion/sidequestion"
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
