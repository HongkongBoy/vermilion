//go:build budget_e2e

package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/notify"
)

var budgetPGPort = flag.Int("budget-pg-port", 0, "本机临时 PostgreSQL 的回环端口")

func TestTaskTokenLimitBrowser(t *testing.T) {
	if *budgetPGPort < 1 || *budgetPGPort > 65535 {
		t.Fatal("请通过 -budget-pg-port 指定临时数据库端口")
	}
	if _, err := os.Stat("../web/out/function/tasks/index.html"); err != nil {
		t.Fatal("请先在 web 目录运行 npm run build:static")
	}
	// 真实投递循环会处理库里所有渠道，因此只允许使用本机一次性空库。
	dsn := fmt.Sprintf("postgres://postgres@127.0.0.1:%d/artex_budget_test?sslmode=disable", *budgetPGPort)
	check, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	var empty bool
	err = check.QueryRowContext(t.Context(), "SELECT NOT EXISTS (SELECT 1 FROM pg_tables WHERE schemaname='public')").Scan(&empty)
	if closeErr := check.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err != nil || !empty {
		t.Fatalf("需要空的 artex_budget_test 临时数据库，连接检查结果 %v", err)
	}
	t.Setenv("ARTEX_PG_DSN", dsn)
	t.Setenv("ARTEX_BUNDLED_MCP_DEFAULTS", "false")
	t.Setenv(notify.AllowLocalTargetsEnv, "1")
	var options ServerOptions
	var sandboxRunner *budgetDockerRunner
	if *budgetDockerImage != "" {
		sandboxRunner = newBudgetDockerRunner(t, *budgetDockerImage)
		options.WorkerCommandRunner = sandboxRunner
	}
	var calls atomic.Int32
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/chat/completions") || calls.Add(1) != 1 {
			http.Error(w, "unexpected inference request", http.StatusBadRequest)
			return
		}
		if sandboxRunner != nil {
			if err := sandboxRunner.startContainer(t, r.Context()); err != nil {
				t.Errorf("首笔计量前启动验收容器失败: %v", err)
				http.Error(w, "fixture unavailable", http.StatusBadRequest)
				return
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"choices": []any{map[string]any{"finish_reason": "stop", "message": map[string]string{
				"role": "assistant", "content": `{"state":"none","allow":[],"deny":[]}`,
			}}},
			"usage": map[string]int{"prompt_tokens": 3984, "completion_tokens": 16, "total_tokens": 4000},
		})
	}))
	defer model.Close()
	hook := newFakeWebhook(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	profile, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: "任务额度联调", Format: "openai", Model: "fixture", APIKey: uuid.NewString(), BaseURL: model.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetActiveProfile(profile); err != nil {
		t.Fatal(err)
	}
	s := NewWithOptions(t.Context(), m, t.TempDir(), t.TempDir(), t.TempDir(), options)
	defer s.Close()
	if sandboxRunner != nil {
		if err := s.setAntiHoneypotEnabled(t.Context(), true); err != nil {
			t.Fatal(err)
		}
		// 使用独立的运行中任务，避免把额度触顶导致的暂停误判为完整性处置成功。
		if !t.Run("RunnerIntegrityRelease", func(t *testing.T) {
			sandboxRunner.checkIntegrityRelease(t, s)
		}) {
			return
		}
		if !t.Run("RunnerIntegrityReleaseUnconfirmed", func(t *testing.T) {
			sandboxRunner.checkIntegrityReleaseFailure(t, s)
		}) {
			return
		}
	}
	mux := http.NewServeMux()
	mux.Handle("/api/", s.Handler())
	mux.Handle("/", http.FileServer(http.Dir("../web/out")))
	app := httptest.NewServer(mux)
	defer app.Close()
	token, err := signJWT(s.jwtKeySnapshot())
	if err != nil {
		t.Fatal(err)
	}
	input, err := json.Marshal(map[string]string{"url": app.URL, "token": token, "webhook": hook.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "e2e/task-budget-live.mjs")
	cmd.Dir = "../web"
	cmd.Stdin = bytes.NewReader(input)
	output, err := cmd.Output()
	if err != nil {
		if failure, ok := err.(*exec.ExitError); ok {
			t.Logf("浏览器检查失败 %s", strings.ReplaceAll(string(failure.Stderr), token, "[filtered]"))
		}
		t.Fatal(err)
	}
	taskID, err := strconv.ParseInt(strings.TrimSpace(string(output)), 10, 64)
	if err != nil || taskID < 1 {
		t.Fatal("浏览器未返回有效的任务编号")
	}
	task, err := m.pg.GetTask(taskID)
	if err != nil || task == nil || !task.Paused || task.Queued || task.TokenPauseKind != "token_limit_reached" ||
		task.TokenLimit != 4000 || calls.Load() != 1 {
		t.Fatalf("任务应在首次调用达到 4000 Token 上限后暂停，调用数 %d，错误 %v", calls.Load(), err)
	}
	// 先等投递事务提交，避免 Webhook 收包和服务端持久化之间的竞态。
	deadline := time.Now().Add(4 * notifyTick)
	var sent int
	for time.Now().Before(deadline) {
		err = m.pg.QueryRowContext(ctx, `SELECT count(*) FROM notification_deliveries d
		JOIN notification_events e ON e.id=d.event_id
		WHERE e.snapshot->>'task_id'=$1 AND e.kind=$2 AND d.state=$3`,
			strconv.FormatInt(taskID, 10), notify.EventTaskLLMError, db.NotifyStateSent).Scan(&sent)

		if err != nil || sent > 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil || sent != 1 {
		t.Fatalf("已发送的额度通知数 %d，期望 1，错误 %v", sent, err)
	}
	if hook.count() != 1 {
		t.Fatalf("自动投递条数 %d，期望 1", hook.count())
	}
	message := strings.ReplaceAll(markdownText(t, hook.last(t)), `\#`, "#")
	if !strings.Contains(message, fmt.Sprintf("任务 #%d ", taskID)) || !strings.Contains(message, "达到设置上限 0.004M") {
		t.Fatal("暂停通知缺少对应任务或额度")
	}
	if strings.Contains(message, "核对沙箱冻结状态") != (sandboxRunner != nil) {
		t.Fatal("暂停通知中的沙箱提示与任务隔离设置不符")
	}
	if sandboxRunner != nil {
		sandboxRunner.checkFrozen(t, s, taskID)
	}
}
