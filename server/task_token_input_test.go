package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/llmrec"
)

func TestTaskTokenLimitMillions(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want int64
	}{
		{"0", 0}, {"0.000000", 0}, {"1.25", 1_250_000},
		{"0.000123", 123}, {"1.23e-4", 123}, {"0.0000001", 1},
		{"1e-999", 1}, {"1E+2", 100_000_000}, {"1.00000000000000001", 1_000_001},
		{"1e-9007199254740991", 1}, {"1e-9007199254740992", -1},
		{"9007199254.740991", maxExactTaskTokens}, {"9007199254.7409911", -1},
		{"1e99999999999999999999999", -1}, {"1e99", -1}, {"true", -1},
		{"null", -1}, {`"0.1"`, -1}, {"-1", -1}, {"{}", -1}, {"1.", -1},
	} {
		got, err := tokensFromMillions(json.RawMessage(tc.raw))
		if tc.want < 0 && err == nil || tc.want >= 0 && (got != tc.want || err != nil) {
			t.Errorf("输入 %s，换算得到 %d，错误 %v，期望 %d", tc.raw, got, err, tc.want)
		}
	}
}

func TestTaskTokenLimitSchemaUpgradePostgresIntegration(t *testing.T) {
	pg := openSandboxIntegrationDB(t)
	pg.SetMaxOpenConns(1)
	// 仅在当前 PG 会话里模拟旧工具记录，不改动测试数据库中的全局绑定。
	if _, err := pg.Exec(`CREATE TEMP TABLE tools (LIKE public.tools INCLUDING ALL);
		CREATE TEMP TABLE settings (LIKE public.settings INCLUDING ALL);
		INSERT INTO tools(key, description, schema, agents, enabled) VALUES (
			'spawn_task', '自定义说明', '{"type":"object","properties":{"goal":{"type":"string","description":"原说明"}},"required":["goal"]}',
			'["fixture"]', false)`); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{pg: pg}}
	s.upgradeTaskTokenLimitSchema()
	s.upgradeTaskTokenLimitSchema()
	tool, err := pg.GetTool("spawn_task")
	if err != nil || tool == nil {
		t.Fatalf("读取升级结果失败: %v", err)
	}
	if tool.Enabled || tool.Description != "自定义说明" || len(tool.Agents) != 1 || tool.Agents[0] != "fixture" {
		t.Fatal("升级不应改动原有描述、绑定或启用状态")
	}
	var schema struct {
		Properties map[string]json.RawMessage `json:"properties"`
		Required   []string                   `json:"required"`
	}
	if err := json.Unmarshal(tool.Schema, &schema); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(schema.Properties["goal"], []byte("原说明")) || len(schema.Required) != 1 || schema.Required[0] != "goal" {
		t.Fatal("已有字段或必填项被覆盖")
	}
	var amount struct {
		Type string `json:"type"`
		Min  *int   `json:"minimum"`
	}
	if err := json.Unmarshal(schema.Properties["token_limit_m"], &amount); err != nil || amount.Type != "number" || amount.Min == nil || *amount.Min != 0 {
		t.Fatalf("缺少非负的 M 单位预算字段: %v", err)
	}
}

type budgetQueueRunner struct {
	*dedicatedTaskRunnerLifecycleFake
}

func (*budgetQueueRunner) CheckDedicatedRunner(ctx context.Context) error { return ctx.Err() }

func TestTaskTokenLimitCreationPaths(t *testing.T) {
	if _, _, err := db.DSN(); err != nil {
		t.Skip("requires a PostgreSQL fixture")
	}
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(true, 1); err != nil {
		t.Fatal(err)
	}
	// 没有模型的合成任务只进入等待队列，避免在测试中启动实际工作。
	s := newAdmissionTestServer(t, m, func(*Task) bool { return false })
	defer s.Close()
	isolated := m.AntiHoneypotEnabled()
	if isolated {
		s.workerCommandRunner = &budgetQueueRunner{&dedicatedTaskRunnerLifecycleFake{&taskRunnerLifecycleFake{}}}
	}
	for _, path := range []string{"api", "tool"} {
		for _, tc := range []struct {
			name   string
			fields string
			want   int64
		}{
			{"M单位", `,"token_limit_m":0.0000041`, 5},
			{"首笔用量超过限额", `,"token_limit_m":0.000004`, 4},
			{"整数额度", `,"token_limit":5`, 5},
			{"未设置", "", 0},
			{"明确不限额", `,"token_limit_m":0`, 0},
			{"负数", `,"token_limit_m":-1`, -1},
			{"无效数字", `,"token_limit_m":"无效"`, -1},
			{"空值", `,"token_limit_m":null`, -1},
			{"整数空值", `,"token_limit":null`, -1},
			{"非整数", `,"token_limit":0.5`, -1},
			{"超出精度", `,"token_limit":9007199254740992`, -1},
			{"单位冲突", `,"token_limit_m":1,"token_limit":0`, -1},
			{"重复M额度", `,"token_limit_m":1,"token_limit_m":0`, -1},
			{"重复整数额度", `,"token_limit":5,"token_limit":0`, -1},
			{"大小写重复", `,"token_limit_m":1,"TOKEN_LIMIT_M":0`, -1},
			{"转义后重复", `,"token_limit":5,"token_\u006cimit":0`, -1},
		} {
			t.Run(path+"/"+tc.name, func(t *testing.T) {
				before := len(m.List())
				raw := `{"description":"测试预算","goal":"核对计量"` + tc.fields + "}"
				var id string
				var rejected bool
				if path == "api" {
					rec := httptest.NewRecorder()
					s.createTask(rec, httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(raw)))
					rejected = rec.Code == http.StatusBadRequest
					if !rejected {
						var dto TaskDTO
						if rec.Code != http.StatusCreated || json.Unmarshal(rec.Body.Bytes(), &dto) != nil {
							t.Fatalf("创建任务返回异常，HTTP %d", rec.Code)
						}
						id = dto.ID
					}
				} else {
					result, err := s.toolSpawnTask().Call(t.Context(), json.RawMessage(raw), nil)
					if err != nil {
						t.Fatal(err)
					}
					rejected = result.IsError
					if !rejected {
						id = strings.TrimPrefix(result.Flatten(), "task created: ")
					}
				}
				if rejected {
					if tc.want >= 0 || len(m.List()) != before {
						t.Fatal("有效额度被拒绝或拒绝后仍创建了任务")
					}
					return
				}
				n := mustTaskID(t, id)
				t.Cleanup(func() {
					for _, query := range []string{
						`DELETE FROM notification_events WHERE snapshot->>'task_id'=$1`,
						`DELETE FROM llm_usage WHERE task_id=$1`,
					} {
						if _, err := m.pg.Exec(query, id); err != nil {
							t.Errorf("清理测试用量和事件失败: %v", err)
						}
					}
					if _, err := m.DeleteTask(id, DeleteTaskOptions{}); err != nil {
						t.Errorf("清理测试任务失败: %v", err)
					}
				})
				if tc.want < 0 {
					t.Fatal("无效预算被接受并创建了任务")
				}
				task, ok := m.Task(id)
				row, err := m.pg.GetTask(n)
				if !ok || err != nil || row == nil || task.currentTokenLimit() != tc.want || row.TokenLimit != tc.want {
					t.Fatalf("首次调用前应已保存 %d 个 Token 的上限，错误 %v", tc.want, err)
				}
				if task.AntiHoneypotEnabled != isolated || row.AntiHoneypotEnabled != isolated {
					t.Fatal("创建任务时未保留测试库的隔离设置")
				}
				if tc.want == 0 {
					return
				}
				provider := &scriptedLLMProvider{events: []llm.StreamEvent{
					{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 3}},
					{Type: llm.SEMessageDelta, Usage: llm.Usage{OutputTokens: 2}},
					{Type: llm.SEMessageStop},
				}}
				recorder := llmrec.WrapWithUsageObserverAndAdmission(provider, m.pg, "fixture", "fixture", "", "",
					func() bool { return false }, s.taskTokenUsageRecorded, s.admitTaskTokenCall)
				ctx := llmrec.WithTaskID(t.Context(), id)
				if _, _, _, err := recorder.Complete(ctx, llm.CompletionRequest{}); err != nil {
					t.Fatal(err)
				}
				if _, _, _, err := recorder.Complete(ctx, llm.CompletionRequest{}); !errors.Is(err, errTaskTokenLimitReached) || provider.calls != 1 {
					t.Fatalf("触顶后仍向模型发送请求或拒绝原因错误，调用次数 %d，错误 %v", provider.calls, err)
				}
				state := task.lifecycleSnapshot()
				if !state.Paused || state.Queued || state.TokenPauseKind != "token_limit_reached" {
					t.Fatal("触顶后应从队列中移出并暂停")
				}
				var count int
				if err := m.pg.QueryRow(`SELECT count(*) FROM notification_events WHERE snapshot->>'task_id'=$1
					AND snapshot->>'llm_error_kind'='token_limit_reached'`, id).Scan(&count); err != nil || count != 1 {
					t.Fatalf("触顶应仅生成一个通知事件，实际 %d，错误 %v", count, err)
				}
			})
		}
	}
}
