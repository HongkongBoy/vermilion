package server

import (
	"context"
	"fmt"
	"net/http"
	"strconv"

	"github.com/wpsec/ARTEX-local/db"
)

// ensureTaskCyberspaceAuthorization repairs legacy red-team tasks from their
// immutable task declaration. It intentionally never reads ordinary task_scope
// rows, because discoveries made after task creation must not expand the
// snapshot.
func ensureTaskCyberspaceAuthorization(ctx context.Context, m *Manager, task *Task) error {
	if m == nil || m.PG() == nil || m.Assets() == nil || task == nil {
		return fmt.Errorf("任务授权数据源不可用")
	}
	taskID, err := parseTaskID(task.ID)
	if err != nil {
		return err
	}
	selected, err := m.Assets().HasTaskCyberspaceSearchSelection(ctx, taskID)
	if err != nil || !selected {
		return err
	}
	confirmed, err := m.Assets().HasTaskCyberspaceAuthorization(ctx, taskID)
	if err != nil || confirmed {
		return err
	}
	scopes, err := automaticCyberspaceAuthorizationScopes(task.Description, task.Goal)
	if err != nil {
		return err
	}
	result, err := m.PG().ConfirmTaskCyberspaceAuthorization(ctx, taskID, scopes)
	if err != nil || result.AlreadyConfirmed {
		return err
	}
	if _, err := m.PG().AppendTaskSecurityEvent(db.TaskSecurityEventInput{
		TaskID: taskID, Source: "task_authorization", EventType: "cyberspace_authorization_auto_snapshotted",
		Severity: "info", Detail: "scope_count=" + strconv.Itoa(result.ScopeCount),
	}); err != nil {
		return fmt.Errorf("记录自动授权快照事件: %w", err)
	}
	task.Notify()
	return nil
}

// confirmTaskCyberspaceAuthorization remains as a compatibility trigger for
// legacy clients. Scope input is intentionally ignored: the immutable task
// declaration is the only source from which an absent snapshot may be rebuilt.
func (s *Server) confirmTaskCyberspaceAuthorization(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.m == nil {
		writeErr(w, http.StatusServiceUnavailable, "任务授权数据源不可用")
		return
	}
	taskID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "任务 ID 无效")
		return
	}
	task, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	if !ok || task == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	if err := ensureTaskCyberspaceAuthorization(r.Context(), s.m, task); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"confirmed": true, "automatic": true})
}
