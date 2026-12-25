package server

import (
	"context"
	"errors"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/wpsec/ARTEX-local/agent"
	"github.com/wpsec/ARTEX-local/db"
)

const maxExactTaskTokens = 1<<53 - 1

var (
	errTaskTokenLimitReached     = errors.New("任务 Token 上限已达到，任务已自动暂停")
	errTaskTokenUsageUnavailable = errors.New("无法确认任务 Token 用量，任务已暂停")
)

func (state taskLifecycleState) needsTokenUsageReview() bool {
	return state.Paused && state.TokenPauseKind == "token_usage_unavailable"
}

func (t *Task) currentTokenLimit() int64 {
	t.lifecycleMu.RLock()
	defer t.lifecycleMu.RUnlock()
	return t.TokenLimit
}

func validTaskTokenLimit(limit int64) bool {
	return limit >= 0 && limit <= maxExactTaskTokens
}

func isTaskTokenBudgetError(err error) bool {
	return errors.Is(err, errTaskTokenLimitReached) || errors.Is(err, errTaskTokenUsageUnavailable)
}

// Waiters retain the entry so one task cannot split across separate gates.
type taskTokenGateEntry struct {
	slot chan struct{}
	refs int
}

func (s *Server) admitTaskTokenCall(ctx context.Context, taskID string, _ *llm.CompletionRequest) (func(), error) {
	task, exists := s.m.Task(taskID)
	if !exists || task.currentTokenLimit() <= 0 {
		return nil, nil
	}

	release, err := s.acquireTaskTokenGate(ctx, taskID)
	if err != nil {
		return nil, err
	}
	if _, _, err := s.taskTokenBudgetRemaining(taskID); err != nil {
		release()
		return nil, err
	}
	return release, nil
}

func (s *Server) acquireTaskTokenGate(ctx context.Context, taskID string) (func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if taskID == "" {
		return nil, nil
	}

	s.taskTokenGateMu.Lock()
	if s.taskTokenGates == nil {
		s.taskTokenGates = make(map[string]*taskTokenGateEntry)
	}
	entry := s.taskTokenGates[taskID]
	if entry == nil {
		entry = &taskTokenGateEntry{slot: make(chan struct{}, 1)}
		s.taskTokenGates[taskID] = entry
	}
	entry.refs++
	s.taskTokenGateMu.Unlock()

	releaseReference := func() {
		s.taskTokenGateMu.Lock()
		entry.refs--
		if entry.refs == 0 && s.taskTokenGates[taskID] == entry {
			delete(s.taskTokenGates, taskID)
		}
		s.taskTokenGateMu.Unlock()
	}

	select {
	case <-ctx.Done():
		releaseReference()
		return nil, ctx.Err()
	case entry.slot <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-entry.slot
			releaseReference()
			return nil, err
		}
	}

	var once sync.Once
	return func() {
		once.Do(func() {
			<-entry.slot
			releaseReference()
		})
	}, nil
}

func (s *Server) taskTokenUsageRecorded(taskID string, recordErr error) {
	if err := s.checkTaskTokenBudget(taskID, recordErr); err != nil && !isTaskTokenBudgetError(err) {
		log.Printf("[task-token] task %s 检查 Token 上限失败: %v", taskID, err)
	}
}

func (s *Server) checkTaskTokenBudget(taskID string, recordErr error) error {
	t, exists := s.m.Task(taskID)
	if !exists || t.currentTokenLimit() <= 0 {
		return nil
	}
	if recordErr != nil {
		s.pauseTaskForTokenLimit(t, "token_usage_unavailable", 0)
		return errTaskTokenUsageUnavailable
	}
	_, _, err := s.taskTokenBudgetRemaining(taskID)
	return err
}

func (s *Server) taskTokenBudgetRemaining(taskID string) (int64, bool, error) {
	t, exists := s.m.Task(taskID)
	if !exists {
		return 0, false, nil
	}
	state := t.lifecycleSnapshot()
	limit := state.TokenLimit
	if limit <= 0 {
		return 0, false, nil
	}
	// 不完整的用量记录可能低于上限，排队请求取得门禁后仍须检查暂停原因。
	if state.needsTokenUsageReview() {
		return 0, true, errTaskTokenUsageUnavailable
	}
	used, err := s.readTaskTokenUsage(t, limit)
	if err != nil {
		s.pauseTaskForTokenLimit(t, taskTokenPauseKind(err), used)
		return 0, true, err
	}
	return limit - used, true, nil
}

func taskTokenPauseKind(err error) string {
	if errors.Is(err, errTaskTokenLimitReached) {
		return "token_limit_reached"
	}
	return "token_usage_unavailable"
}

func (s *Server) restoreTaskTokenBudgets(tasks []*Task) {
	var ids []string
	var limited []*Task
	for _, t := range tasks {
		state := t.lifecycleSnapshot()
		// 普通暂停期间的只读调用也可能在记账后、通知前被进程退出打断。
		if state.TokenLimit <= 0 || (state.Paused && state.TokenPauseKind != "") || isTerminalStatus(state.Status) || db.IsTaskStopState(state.Status) {
			continue
		}
		ids = append(ids, t.ID)
		limited = append(limited, t)
	}
	if len(ids) == 0 {
		return
	}
	var budgets map[string]db.TaskTokenBudget
	if s.m.pg != nil {
		ctx, cancel := context.WithTimeout(s.ctx, 5*time.Second)
		var err error
		budgets, err = s.m.pg.TaskTokenBudgetsContext(ctx, ids)
		cancel()
		if err != nil {
			log.Printf("[task-token] 批量核账失败，改为逐任务核对: %v", err)
		}
	}
	for _, t := range limited {
		limit := t.currentTokenLimit()
		budget, found := budgets[t.ID]
		used := budget.Used
		var err error
		if !found {
			used, err = s.readTaskTokenUsage(t, limit)
		} else {
			err = taskTokenUsageError(budget, limit)
		}
		if err != nil {
			s.restoreTaskTokenPause(t, taskTokenPauseKind(err), used, limit)
		}
	}
}

func (s *Server) restoreTaskTokenPause(t *Task, kind string, used, limit int64) {
	if kind == "token_limit_reached" && t.lifecycleSnapshot().Paused && s.m.pg != nil {
		ctx, cancel := context.WithTimeout(s.ctx, 5*time.Second)
		found, err := s.m.pg.BackfillNotifiedTokenPause(ctx, t.ID, limit)
		cancel()
		if err != nil {
			log.Printf("[task-token] task %s 核对历史通知失败，将重试保存暂停和通知: %v", t.ID, err)
		} else if found {
			t.updateLifecycle(func(state *taskLifecycleState) { markTaskTokenPaused(state, kind) })
			return
		}
	}
	// 记账与暂停分两次提交。恢复阶段只补齐暂停和通知，统一由启动流程冻结沙箱。
	changed, saveErr := s.persistTaskTokenPause(t, kind, used, limit)
	if saveErr != nil {
		log.Printf("[task-token] task %s 重启时保存暂停失败，保持本地暂停: %v", t.ID, saveErr)
	} else if !changed {
		log.Printf("[task-token] task %s 重启时任务状态已变更，保持本地暂停", t.ID)
	} else {
		return
	}
	t.updateLifecycle(func(state *taskLifecycleState) { markTaskTokenPaused(state, kind) })
	if saveErr != nil {
		s.scheduleTokenPauseRetry(t, kind, used, limit)
	}
}

func (s *Server) checkTaskResumeBudget(t *Task) error {
	limit := t.currentTokenLimit()
	if limit <= 0 {
		return nil
	}
	_, err := s.readTaskTokenUsage(t, limit)
	if err != nil {
		return err
	}
	return nil
}

// 继续任务时已持有 concMu，读账本不能再次暂停任务或触发第二次通知。
func (s *Server) readTaskTokenUsage(t *Task, limit int64) (int64, error) {
	if s.m.pg == nil {
		return 0, errTaskTokenUsageUnavailable
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	budgets, err := s.m.pg.TaskTokenBudgetsContext(ctx, []string{t.ID})
	budget, found := budgets[t.ID]
	if err != nil || !found {
		return 0, errTaskTokenUsageUnavailable
	}
	return budget.Used, taskTokenUsageError(budget, limit)
}

func taskTokenUsageError(budget db.TaskTokenBudget, limit int64) error {
	if budget.ReviewPending || budget.Used < 0 {
		return errTaskTokenUsageUnavailable
	}
	if budget.Used >= limit {
		return errTaskTokenLimitReached
	}
	return nil
}

func (s *Server) persistTaskTokenPause(t *Task, errorKind string, used, limit int64) (bool, error) {
	if s.m.pg == nil {
		return false, errTaskTokenUsageUnavailable
	}
	ctx, cancel := context.WithTimeout(s.ctx, 5*time.Second)
	defer cancel()
	return s.m.ApplyTaskTokenLimitPause(ctx, t.ID, used, limit, errorKind)
}

// 本地暂停会拦截后续模型请求，不能依赖下一次用量回调来补写暂停和通知。
func (s *Server) scheduleTokenPauseRetry(t *Task, kind string, used, limit int64) {
	if s.m.pg == nil || s.ctx == nil {
		return
	}
	s.goBackground(func() {
		delay := time.Second
		timer := time.NewTimer(delay)
		defer timer.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-timer.C:
			}
			done, err := s.retryTokenPause(t, kind, used, limit)
			if done {
				return
			}
			if s.ctx.Err() != nil {
				return
			}
			if err != nil {
				log.Printf("[task-token] task %s 补存暂停失败，保留本地暂停并重试: %v", t.ID, err)
				delay = min(2*delay, 30*time.Second)
			} else {
				delay = time.Second
			}
			timer.Reset(delay)
		}
	})
}

func (s *Server) retryTokenPause(t *Task, kind string, used, limit int64) (done bool, err error) {
	// 和继续、调额共用写锁，避免在校验之后把已恢复的任务再次暂停。
	if !s.m.taskStateMu.TryLock() {
		return false, nil
	}
	defer s.m.taskStateMu.Unlock()
	current, ok := s.m.Task(t.ID)
	if !ok || current != t {
		return true, nil
	}
	state := t.lifecycleSnapshot()
	if !state.Paused || state.TokenPauseKind != kind || state.TokenLimit <= 0 ||
		isTerminalStatus(state.Status) || db.IsTaskStopState(state.Status) {
		return true, nil
	}
	// 调额只解除旧的触顶原因，不能解除待核对的用量。
	if state.needsTokenUsageReview() {
		limit = state.TokenLimit
	} else if state.TokenLimit != limit {
		return true, nil
	}
	if s.engine != nil && s.engine.IsDeleting(t.ID) {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(s.ctx, 2*time.Second)
	defer cancel()
	if kind == "token_limit_reached" {
		found, err := s.m.pg.BackfillNotifiedTokenPause(ctx, t.ID, limit)
		if err != nil {
			log.Printf("[task-token] task %s 补存时核对历史通知失败，将尝试保存暂停: %v", t.ID, err)
		} else if found {
			return true, nil
		}
	}
	_, err = s.m.applyTaskTokenLimitPauseLocked(ctx, t.ID, used, limit, kind)
	return err == nil, err
}

func (s *Server) pauseTaskForTokenLimit(t *Task, errorKind string, used int64) bool {
	if t == nil || s.engine.IsDeleting(t.ID) {
		return false
	}
	s.concMu.Lock()
	defer s.concMu.Unlock()
	current, exists := s.m.Task(t.ID)
	if !exists || current != t || s.engine.IsDeleting(t.ID) {
		return false
	}
	lifecycle := t.lifecycleSnapshot()
	if (lifecycle.Paused && lifecycle.TokenPauseKind != "") || isTerminalStatus(lifecycle.Status) || db.IsTaskStopState(lifecycle.Status) ||
		(errorKind == "token_limit_reached" && used < lifecycle.TokenLimit) {
		return false
	}
	changed, err := s.persistTaskTokenPause(t, errorKind, used, lifecycle.TokenLimit)
	if err != nil {
		log.Printf("[task-token] task %s 自动暂停持久化失败: %v", t.ID, err)
		s.pauseTaskInMemory(t, errorKind)
		s.scheduleTokenPauseRetry(t, errorKind, used, lifecycle.TokenLimit)
		return false
	}
	if !changed {
		return false
	}
	s.engine.Pause(t.ID, agent.AbortLLMUnavailable)
	s.cancelTaskChat(t.ID, agent.AbortChatLLMUnavailable)
	pauseErr := s.pauseTaskSandbox(context.Background(), t)
	if pauseErr != nil {
		log.Printf("[task-token] task %s sandbox pause failed: %v", t.ID, pauseErr)
		s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", IsError: true,
			Summary: "任务暂停未完成，沙箱冻结未确认；后续任务工作已停止派发，请重试暂停或停止任务。"})
	}
	summary := "任务 Token 用量无法确认，已自动暂停。"
	if errorKind == "token_limit_reached" {
		summary = "任务已达到 Token 上限，已自动暂停。"
	}
	if pauseErr != nil {
		summary = "Token 限额已触发暂停，但沙箱冻结未确认；请重试暂停或停止任务。"
	}
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", IsError: true, Summary: summary})
	s.goBackground(s.reconcileConcurrency)
	return true
}

func markTaskTokenPaused(state *taskLifecycleState, kind string) {
	state.TokenPauseKind = kind
	state.Paused = true
	state.Queued = false
	state.QueuedAt = 0
}

func (s *Server) pauseTaskInMemory(t *Task, kind string) {
	t.updateLifecycle(func(state *taskLifecycleState) { markTaskTokenPaused(state, kind) })
	if s.engine != nil {
		s.engine.Pause(t.ID, agent.AbortLLMUnavailable)
	}
	s.cancelTaskChat(t.ID, agent.AbortChatLLMUnavailable)
	if err := s.pauseTaskSandbox(context.Background(), t); err != nil {
		log.Printf("[task-token] task %s in-memory sandbox pause failed: %v", t.ID, err)
	}
}

func (s *Server) raiseTaskTokenLimit(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	id := r.PathValue("id")
	taskID, err := parseTaskID(id)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "无效的任务编号")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var req struct {
		Expected int64 `json:"expected_token_limit"`
		Limit    int64 `json:"token_limit"`
	}
	if err := decode(r, &req); err != nil || req.Expected <= 0 || req.Limit <= req.Expected || req.Limit > maxExactTaskTokens {
		writeErr(w, http.StatusBadRequest, "请填写高于当前上限的有效 Token 总额度")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	// 模型请求在持有任务额度锁时可能因超额而获取 concMu，修改额度必须保持相同的加锁顺序。
	release, err := s.acquireTaskTokenGate(ctx, id)
	if err != nil {
		writeErr(w, http.StatusConflict, "任务仍在结算用量，请稍后重试")
		return
	}
	defer release()
	if code, message := s.savePausedTaskTokenLimit(ctx, id, taskID, req.Expected, req.Limit); code != http.StatusOK {
		writeErr(w, code, message)
		return
	}
	writeJSON(w, http.StatusOK, map[string]int64{"token_limit": req.Limit})
}

func (s *Server) savePausedTaskTokenLimit(ctx context.Context, id string, taskID, expected, limit int64) (int, string) {
	s.concMu.Lock()
	defer s.concMu.Unlock()
	task, ok := s.m.Task(id)
	if !ok || s.engine.IsDeleting(id) {
		return http.StatusNotFound, "任务不存在或已删除"
	}
	s.m.taskStateMu.Lock()
	defer s.m.taskStateMu.Unlock()
	state := task.lifecycleSnapshot()
	if !state.Paused || isTerminalStatus(state.Status) || state.TokenLimit != expected {
		return http.StatusConflict, "任务状态或上限已变更，请刷新后重试"
	}
	used, err := s.m.pg.TaskLLMTokenTotalContext(ctx, id)
	if err != nil || used < 0 {
		return http.StatusServiceUnavailable, "无法读取任务用量，请稍后重试"
	}
	if limit <= used {
		return http.StatusBadRequest, "新上限必须高于已记账的实际 Token 用量"
	}
	changed, err := s.m.pg.RaisePausedTaskTokenLimit(ctx, taskID, expected, limit)
	if err != nil {
		log.Printf("[task] task_id=%s 保存 Token 上限失败 %v", id, err)
		return http.StatusInternalServerError, "保存 Token 上限失败"
	}
	if !changed {
		return http.StatusConflict, "任务状态或上限已变更，请刷新后重试"
	}
	task.updateLifecycle(func(state *taskLifecycleState) {
		state.TokenLimit = limit
		if state.TokenPauseKind == "token_limit_reached" {
			state.TokenPauseKind = ""
		}
	})
	return http.StatusOK, ""
}
