package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestTaskCreationKeepsOriginalTextAndLogsDiagnosticFields(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	marker := uuid.NewString()
	target := url.URL{Scheme: "https", Host: "192.0.2.187:8443", User: url.UserPassword(marker, marker), Path: "/" + marker}
	target.RawQuery = url.Values{"note": {marker}}.Encode()
	description := "合成任务 " + target.String()
	goal := "核对描述和目标 " + marker
	payload, err := json.Marshal(map[string]any{
		"description": description, "goal": goal, "token_limit": 1200, "honeypot_avoidance_enabled": false,
	})
	if err != nil {
		t.Fatal(err)
	}

	var captured bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&captured)
	defer log.SetOutput(previous)
	created := request(http.MethodPost, "/api/tasks", string(payload))
	log.SetOutput(previous)
	if created.Code != http.StatusCreated {
		t.Fatalf("创建任务返回 %d", created.Code)
	}
	var dto TaskDTO
	if err := json.Unmarshal(created.Body.Bytes(), &dto); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := s.m.DeleteTask(dto.ID, DeleteTaskOptions{DeleteAssets: true}); err != nil {
			t.Errorf("清理合成任务失败: %v", err)
		}
	}()
	id, err := parseTaskID(dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := s.m.pg.GetTask(id)
	if err != nil || stored == nil || stored.Description != description || stored.Goal != goal {
		t.Fatal("任务原文未完整保存")
	}
	res := request(http.MethodGet, "/api/tasks/"+dto.ID, "")
	var detail TaskDTO
	if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &detail) != nil || detail.Description != description || detail.Goal != goal {
		t.Fatal("任务详情未返回原始描述与目标")
	}
	lines := captured.String()
	if strings.Contains(lines, marker) {
		t.Fatal("通用日志包含原始输入标记")
	}
	for _, want := range []string{"[task] task_id=" + dto.ID + " ", "token_limit=1200", "[seed] task_id=" + dto.ID + " ",
		"target=\"https://" + target.Host + "\"", "stage=asset", "asset_id="} {
		if !strings.Contains(lines, want) {
			t.Errorf("缺少诊断字段 %s", want)
		}
	}
}

func TestSeedDiagnosticsUseClassifiedErrors(t *testing.T) {
	t.Parallel()
	marker := uuid.NewString()
	for _, tc := range []struct {
		err  error
		want string
	}{
		{fmt.Errorf("write failed: %w", &pgconn.PgError{Code: "23505", Detail: marker}), `sqlstate="23505"`},
		{context.DeadlineExceeded, "reason=timeout"},
		{context.Canceled, "reason=canceled"},
	} {
		if got := seedErrorDetail(tc.err); got != tc.want {
			t.Errorf("错误分类应为 %s", tc.want)
		}
	}
}
