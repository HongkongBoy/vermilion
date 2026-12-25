package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	pgdb "github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/runner"
	"github.com/wpsec/ARTEX-local/traffic"
)

func newRemovalFixture(t *testing.T, isolated bool) (*Server, *Task, *taskRunnerLifecycleFake, string) {
	t.Helper()
	if _, _, err := pgdb.DSN(); err != nil {
		t.Skip("requires a PostgreSQL fixture")
	}
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Error(err)
		}
	})
	s := newAdmissionTestServer(t, m, func(*Task) bool { return false })
	task, err := m.CreateTaskWithOptions("回收测试", "合成数据", pgdb.TaskCreateOptions{AntiHoneypotEnabledOverride: new(bool)})
	if err != nil {
		t.Fatal(err)
	}
	id := mustTaskID(t, task.ID)
	t.Cleanup(func() {
		if _, err := m.pg.Exec(`DELETE FROM tasks WHERE id=$1`, id); err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(s.Close)
	// 模拟历史隔离任务，避免修改其他测试共享的系统开关。
	if isolated {
		if _, err := m.pg.Exec(`UPDATE tasks SET anti_honeypot_enabled=true WHERE id=$1`, id); err != nil {
			t.Fatal(err)
		}
		task.AntiHoneypotEnabled = true
	}
	if err := m.ApplyTaskPause(task.ID); err != nil {
		t.Fatal(err)
	}
	workspace := taskWorkspaceDir(m.dir, task.ID, task.WorkspaceKey)
	if err := os.MkdirAll(workspace, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(workspace, "fixture.txt")
	if err := os.WriteFile(path, []byte("合成数据"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctrl := &taskRunnerLifecycleFake{err: errors.New("synthetic transport error")}
	s.workerCommandRunner = &dedicatedTaskRunnerLifecycleFake{ctrl}
	s.engine.SetRunnerTaskCloserWithCause(func(id int64, cause string) error {
		return s.closeTaskRunner(t.Context(), id, cause)
	})
	return s, task, ctrl, path
}

func assertTaskRetained(t *testing.T, s *Server, task *Task, path string) {
	t.Helper()
	persisted, err := s.m.pg.GetTask(mustTaskID(t, task.ID))
	if err != nil || persisted == nil || !persisted.Paused || s.engine.IsDeleting(task.ID) || !s.engine.IsPaused(task.ID) {
		t.Fatalf("释放失败后应恢复任务的暂停状态，err=%v", err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "合成数据" {
		t.Fatalf("释放失败后应保留原始文件，err=%v", err)
	}
}

func TestArchiveRequiresRunnerReleaseBeforeCommit(t *testing.T) {
	s, task, ctrl, path := newRemovalFixture(t, true)
	id := mustTaskID(t, task.ID)
	calls := 0
	ctrl.onClose = func() { calls++ }
	job, err := s.m.pg.QueueTaskArchive(id)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.runOneTaskArchiveJobWithContext(t.Context()); err == nil {
		t.Fatal("释放失败时错误地完成了归档")
	}
	failed, err := s.m.pg.GetTaskArchive(job.ID)
	if err != nil || failed == nil || failed.State != "archive_failed" || !strings.Contains(failed.Error, "释放") || strings.Contains(failed.Error, ctrl.err.Error()) {
		t.Fatalf("应记录可重试且不包含底层通信信息的失败原因，err=%v", err)
	}
	assertTaskRetained(t, s, task, path)
	ctrl.err = nil
	if _, err := s.m.pg.QueueTaskArchive(id); err != nil {
		t.Fatal(err)
	}
	if err := s.runOneTaskArchiveJobWithContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	ready, err := s.m.pg.GetTaskArchive(job.ID)
	if err != nil || ready == nil || ready.State != "ready" || calls != 2 || ctrl.closedTaskID != id || ctrl.cause != runner.TaskDestructionCauseDeleted || s.engine.IsDeleting(task.ID) {
		t.Fatalf("重试成功后应完成归档，每次尝试仅释放一次，calls=%d err=%v", calls, err)
	}
}

func TestDeleteRequiresRunnerReleaseBeforeCommit(t *testing.T) {
	s, task, ctrl, path := newRemovalFixture(t, false)
	calls := 0
	ctrl.onClose = func() { calls++ }
	request := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodDelete, "/tasks", strings.NewReader(`{"delete_files":true}`))
		req.SetPathValue("id", task.ID)
		response := httptest.NewRecorder()
		s.pgDeleteTask(response, req)
		return response
	}
	response := request()
	if response.Code != http.StatusConflict || strings.Contains(response.Body.String(), ctrl.err.Error()) {
		t.Fatalf("释放失败应拒绝删除且不回显底层通信错误，HTTP %d", response.Code)
	}
	assertTaskRetained(t, s, task, path)
	ctrl.err = nil
	if response := request(); response.Code != http.StatusOK || calls != 2 || s.engine.IsDeleting(task.ID) {
		t.Fatalf("重试删除失败或重复释放，HTTP %d calls=%d", response.Code, calls)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("成功后应删除指定文件，err=%v", err)
	}
}

func TestDeleteReportsFileRestoreConflictAfterReleaseFailure(t *testing.T) {
	s, task, ctrl, path := newRemovalFixture(t, false)
	ctrl.onClose = func() {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("并发文件"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(http.MethodDelete, "/tasks", strings.NewReader(`{"delete_files":true}`))
	req.SetPathValue("id", task.ID)
	res := httptest.NewRecorder()
	s.pgDeleteTask(res, req)
	if res.Code != http.StatusInternalServerError || !strings.Contains(res.Body.String(), "暂存文件恢复失败") ||
		strings.Contains(res.Body.String(), s.m.dir) || strings.Contains(res.Body.String(), ctrl.err.Error()) {
		t.Fatalf("回滚冲突必须单独告警且不能回显工作目录或通信错误，HTTP %d", res.Code)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "并发文件" {
		t.Fatalf("回滚不得覆盖并发写入，err=%v", err)
	}
}

func TestArchiveStorageFailureCanRetryAndRestore(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	task, err := m.CreateTask("归档重试", "合成文件归档", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	id := mustTaskID(t, task.ID)
	defer func() { _, _ = m.pg.Exec(`DELETE FROM tasks WHERE id=$1`, id) }()
	if err := m.ApplyTaskPause(task.ID); err != nil {
		t.Fatal(err)
	}
	workspace := taskWorkspaceDir(m.dir, task.ID, task.WorkspaceKey)
	if err := os.MkdirAll(workspace, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(workspace, "fixture.txt")
	content := []byte(strings.Repeat("合成归档数据\n", 2000))
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	queued, err := m.pg.QueueTaskArchive(id)
	if err != nil {
		t.Fatal(err)
	}
	job, err := m.pg.ClaimTaskArchiveJob(t.Context())
	if err != nil || job == nil || job.ID != queued.ID || job.ArchiveStartedAt == nil {
		t.Fatalf("归档队列任务=%+v err=%v", job, err)
	}
	if err := m.pg.FailTaskArchiveJobContext(t.Context(), job.ID, job.State, archiveFailureReason(syscall.ENOSPC)); err != nil {
		t.Fatal(err)
	}
	failed, err := m.pg.GetTaskArchive(job.ID)
	if err != nil || failed == nil || failed.State != "archive_failed" || !strings.Contains(failed.Error, "空间不足") {
		t.Fatalf("磁盘空间不足后应保留可重试状态：%+v err=%v", failed, err)
	}
	s := newAdmissionTestServer(t, m, nil)
	retry := httptest.NewRequest(http.MethodPost, "/archive", nil)
	retry.SetPathValue("id", task.ID)
	response := httptest.NewRecorder()
	s.queueTaskArchive(response, retry)
	if response.Code != http.StatusAccepted {
		t.Fatalf("归档重试响应=%d body=%s", response.Code, response.Body.String())
	}
	if err := s.runOneTaskArchiveJobWithContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	ready, err := m.pg.GetTaskArchive(job.ID)
	if err != nil || ready == nil || ready.State != "ready" || ready.ArchiveStartedAt == nil || ready.ArchivedAt == nil || ready.CompressedSize <= 0 {
		t.Fatalf("重试完成后的归档=%+v err=%v", ready, err)
	}
	if _, err := m.pg.QueueTaskArchiveRestore(job.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.runOneTaskArchiveJobWithContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	restored, err := os.ReadFile(path)
	if err != nil || string(restored) != string(content) {
		t.Fatalf("文件还原失败：size=%d err=%v", len(restored), err)
	}
}

func TestTaskTokenBudgetRestoresPendingReviewFromArchive(t *testing.T) {
	s, task := newTokenPauseFixture(t)
	id := mustTaskID(t, task.ID)
	if err := s.m.ApplyTaskPause(task.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.InsertLLMUsage(&pgdb.LLMUsage{
		TaskID: task.ID, ExplorationID: task.ExpID, InputTokens: 2, ReviewPending: true,
	}); err != nil {
		t.Fatal(err)
	}
	job, err := s.m.pg.QueueTaskArchive(id)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.runOneTaskArchiveJobWithContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	// 避免残留任务行的旧值掩盖归档包没有保存核量状态的问题。
	if _, err := s.m.pg.Exec(`UPDATE tasks SET token_usage_review_pending=false WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.QueueTaskArchiveRestore(job.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.runOneTaskArchiveJobWithContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	loaded, ok := s.m.Task(task.ID)
	if !ok || !loaded.lifecycleSnapshot().needsTokenUsageReview() || !s.engine.IsPaused(task.ID) {
		t.Fatal("还原归档后应立即等待核对用量")
	}
	budgets, err := s.m.pg.TaskTokenBudgetsContext(t.Context(), []string{task.ID})
	if err != nil || budgets[task.ID].Used != 2 || budgets[task.ID].ReviewPending {
		t.Fatalf("暂停后应保留已知用量并完成核量标记交接: %v err=%v", budgets, err)
	}
}

func TestArchiveMissingTrafficBodyNeedsConfirmationAndRestoresMetadata(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	m.traffic, err = traffic.Open(filepath.Join(m.dir, "traffic"), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTask("归档缺失流量正文", "保留合成流量元数据", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	id := mustTaskID(t, task.ID)
	defer func() {
		if _, err := m.pg.Exec(`DELETE FROM tasks WHERE id=$1`, id); err != nil {
			t.Errorf("清理合成任务：%v", err)
		}
	}()
	if err := m.ApplyTaskPause(task.ID); err != nil {
		t.Fatal(err)
	}
	host := fmt.Sprintf("2001:db8::%x", id)
	const exchange = "archive-missing-response-body"
	if _, err := m.Assets().UpsertIP(pgdb.UpsertIPReq{IP: host, TaskID: id}); err != nil {
		t.Fatal(err)
	}
	index := m.traffic.DB()
	if _, err := index.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,1,?,'POST','/test',?,200,'text/plain',7,19,'')`, exchange, host, "http://["+host+"]/test"); err != nil {
		t.Fatal(err)
	}
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte("missing test body")))
	if _, err := index.Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_blob)
VALUES(?,'POST /test HTTP/1.1',?,'HTTP/1.1 200 OK',?)`, exchange, []byte("payload"), hash); err != nil {
		t.Fatal(err)
	}
	if _, err := index.Exec(`INSERT INTO blob_refs(hash,exchange_id) VALUES(?,?)`, hash, exchange); err != nil {
		t.Fatal(err)
	}
	s := newAdmissionTestServer(t, m, nil)
	request := func(body string, want int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/archive", strings.NewReader(body))
		req.SetPathValue("id", task.ID)
		res := httptest.NewRecorder()
		s.queueTaskArchive(res, req)
		if res.Code != want {
			t.Fatalf("归档响应=%d want=%d body=%s", res.Code, want, res.Body.String())
		}
	}
	const confirm = `{"allow_missing_traffic_bodies":true}`
	request(confirm, http.StatusConflict)
	request("", http.StatusAccepted)
	if err := s.runOneTaskArchiveJobWithContext(t.Context()); !errors.Is(err, traffic.ErrArchiveTrafficBodyMissing) {
		t.Fatalf("完整归档应因为缺失正文失败：%v", err)
	}
	failed, err := m.pg.GetTaskArchiveByTask(id)
	if err != nil || failed == nil || !failed.CanArchiveWithoutBodies {
		t.Fatalf("归档错误没有标记为可确认重试：%+v %v", failed, err)
	}
	if _, err := m.pg.Exec(`UPDATE task_archives SET error=$2 WHERE id=$1`, failed.ID, "blob "+hash+" 不存在"); err != nil {
		t.Fatal(err)
	}
	request(confirm, http.StatusAccepted)
	if err := s.runOneTaskArchiveJobWithContext(t.Context()); err != nil {
		t.Fatalf("按现有数据归档失败：%v", err)
	}
	ready, err := m.pg.GetTaskArchive(failed.ID)
	if err != nil || ready == nil || ready.State != pgdb.ArchiveReady || !strings.Contains(string(ready.Warnings), "1 个流量正文文件缺失") {
		t.Fatalf("归档缺失提示未保存：%+v %v", ready, err)
	}
	if _, _, err := m.traffic.Get(exchange); err == nil {
		t.Fatal("独占流量在归档后仍可从热存储读取")
	}
	if _, err := m.pg.QueueTaskArchiveRestore(failed.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.runOneTaskArchiveJobWithContext(t.Context()); err != nil {
		t.Fatalf("包含缺失正文标记的归档还原失败：%v", err)
	}
	requestBody, responseBody, err := m.traffic.Get(exchange)
	if err != nil || !strings.Contains(requestBody, "payload") || !strings.Contains(responseBody, "200 OK") {
		t.Fatalf("还原没有保留流量头和可用内容：%q %q %v", requestBody, responseBody, err)
	}
	var refs int
	if err := index.QueryRow(`SELECT count(*) FROM blob_refs WHERE hash=?`, hash).Scan(&refs); err != nil || refs != 0 {
		t.Fatalf("还原留下悬空正文引用：%d %v", refs, err)
	}
}

func TestTaskArchiveAPIQueueListAndLimits(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	// 无专用 Runner 时，隔离任务会在恢复阶段被暂停，无法覆盖运行中归档冲突。
	task, err := m.CreateTaskWithOptions("archive api", "verify 202", pgdb.TaskCreateOptions{AntiHoneypotEnabledOverride: new(bool)})
	if err != nil {
		t.Fatal(err)
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, taskID)
		_ = m.pg.DeleteTask(taskID)
	}()

	// Start with an already-cancelled context so the background archive worker
	// exits before these route-contract assertions enqueue work.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dataDir := t.TempDir()
	s := New(ctx, m, dataDir, dataDir, dataDir)
	s.archiveWG.Wait()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		recorder := httptest.NewRecorder()
		s.Handler().ServeHTTP(recorder, req)
		return recorder
	}

	recorder := request(http.MethodPost, "/api/tasks/"+task.ID+"/archive", "{}")
	if recorder.Code != http.StatusConflict {
		t.Fatalf("running archive status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if err := m.pg.SetPaused(taskID, true); err != nil {
		t.Fatal(err)
	}
	recorder = request(http.MethodPost, "/api/tasks/"+task.ID+"/archive", "{}")
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("archive queue status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var queued struct {
		ID    int64  `json:"id"`
		State string `json:"state"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &queued); err != nil {
		t.Fatal(err)
	}
	if queued.ID <= 0 || queued.State != "archive_queued" {
		t.Fatalf("unexpected queue response: %+v", queued)
	}

	recorder = request(http.MethodGet, "/api/task-archives?page=1&size=10&q="+task.ID, "")
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), fmt.Sprintf(`"task_id":%d`, taskID)) {
		t.Fatalf("archive list status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	ids := make([]string, 101)
	for index := range ids {
		ids[index] = strconv.Itoa(index + 1)
	}
	body, _ := json.Marshal(map[string]any{"task_ids": ids})
	recorder = request(http.MethodPost, "/api/tasks/archive/batch", string(body))
	if recorder.Code != http.StatusBadRequest || !strings.Contains(recorder.Body.String(), "100") {
		t.Fatalf("oversized batch status=%d body=%s", recorder.Code, recorder.Body.String())
	}
}
